#!/usr/bin/env python3
# Tests how NQPTP handles a timing peer list, and when it wakes a clock.
#
# NQPTP is given a list of two addresses for the sender: 127.0.0.2 (the "main" address, the first in
# the list) and 127.0.0.3 ("another" address). Announce, Sync and Follow_Up messages are then made
# up and sent to NQPTP as if they came from those addresses. For each case the test checks:
#  * whether NQPTP sent its wake-up ("awaken") Announce messages to the clock. It should do so, once,
#    after five Announces (about a second) if no Follow_Up has arrived from ANY address;
#  * whether, and from which address, the first Follow_Up was logged;
#  * whether messages are accepted or ignored according to the clock identity in their header:
#    those from another address are accepted only if they carry the expected clock id or the id of
#    the grandmaster named in the main clock's Announce messages.
#
# Usage: sudo ./test-first-announce.py ./nqptp
#
# This must be run as root, because it sends raw IP packets from the addresses above and because
# NQPTP itself needs root to open ports 319 and 320. It also kills any running nqptp process
# ("pkill -x nqptp") at the start of each case, so don't run it where NQPTP is in use.
# Nothing is sent to the network: all the packets go to 127.0.0.1.
# The exit status is the number of failed checks.
import os, re, socket, struct, subprocess, sys, time

BINARY = sys.argv[1]  # the nqptp executable to test
SOCK = "/var/run/nqptp/control"  # NQPTP's control socket
LOG = "/tmp/nqptp-first-announce.log"  # NQPTP's output (at -vv) goes here and is checked
SRC = "127.0.0.2"   # the main address
SRC2 = "127.0.0.3"  # another address of the same sender
# the clock identity of the pretend sender (the one in the Announce, Sync and Follow_Up headers)
CLOCK = bytes.fromhex("a81af159aaf20008")

def udp_from_src(port, payload, src=SRC):
    # NQPTP only accepts packets whose source port is its own port (319 or 320), and it owns those
    # ports on every address, so build the packet by hand and send it from 127.0.0.2.
    udp = struct.pack(">HHHH", port, port, 8 + len(payload), 0) + payload
    ip = struct.pack(">BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton("127.0.0.1"))
    return ip + udp

# Make a PTP message. mtype: 0 is Sync, 8 is Follow_Up and 11 is Announce.
# "clock" is the clock identity in the header, which is that of the sender of the message.
# For a Follow_Up, "tlv" gives the contents of its Follow_Up Information TLV, if it is to have one.
# For an Announce, "gm" is the grandmaster identity it names, which defaults to the sender itself.
FOLLOW_UP_CORRECTION_NS = 0  # the correction field put in Follow_Up messages
ORIGIN_RATE = 1.0  # the preciseOriginTimestamp in Follow_Ups advances at this rate (1.0 is a healthy clock); None gives zeros
ORIGIN_T0 = time.time()
RUN_T0 = time.time()  # the start of the present case
ORIGIN_JUMP_AT = None  # if not None, the seconds into the case at which the origin timestamps jump
ORIGIN_JUMP_NS = 0  # by this many nanoseconds, as when the grandmaster changes
SIGNALING_TLV = None  # if not None, a function from the time in seconds to the TLV bytes put in Signaling messages
SIGNALING_NOW = 0.0

def ptp(mtype, length, seq, clock=CLOCK, gm=None, tlv=None, port=32915, priority1=250):
    h = bytearray(length)
    h[0] = 0x10 | mtype
    h[1] = 2
    h[2:4] = struct.pack(">H", length)
    h[20:28] = clock
    if mtype == 8: h[8:16] = struct.pack(">q", FOLLOW_UP_CORRECTION_NS * 65536)
    if mtype == 8 and ORIGIN_RATE is not None:
        ns = int((time.time() - ORIGIN_T0) * ORIGIN_RATE * 1e9) + 10**12
        if ORIGIN_JUMP_AT is not None and time.time() - RUN_T0 >= ORIGIN_JUMP_AT: ns += ORIGIN_JUMP_NS
        h[34:40] = (ns // 10**9).to_bytes(6, "big"); h[40:44] = struct.pack(">I", ns % 10**9)
    h[28:30] = struct.pack(">H", port)
    h[30:32] = struct.pack(">H", seq)
    if mtype == 11:
        h[47] = priority1; h[52] = 245; h[53:61] = gm if gm else clock
    if mtype == 8 and tlv is not None:
        # a Follow_Up Information TLV. "tlv" is (gmTimeBaseIndicator, lastGmPhaseChange as 12 bytes).
        h[44:48] = struct.pack(">HH", 3, 28)
        h[48:54] = bytes.fromhex("0080c2") + bytes.fromhex("000001")
        h[58:60] = struct.pack(">H", tlv[0]); h[60:72] = tlv[1]
        # optionally cumulativeScaledRateOffset and scaledLastGmFreqChange
        if len(tlv) > 2: h[54:58] = struct.pack(">I", tlv[2])
        if len(tlv) > 3: h[72:76] = struct.pack(">I", tlv[3])
    if mtype == 12 and SIGNALING_TLV is not None:
        h = h + SIGNALING_TLV(SIGNALING_NOW)
        h[2:4] = struct.pack(">H", len(h))
    return bytes(h)

# The reply to an "S" command is lines of text ending with "END". Make a list with one dictionary for each reply:
# "gen", "window" and "addrs", a dictionary, by address, of "main", "clock", "gm", "steps", "age", "ports" (a
# dictionary, by PTP port, of "principal", "n" (a dictionary of the counts), "last") and, for the main address, "W".
STATUS = []
def kv(words):
    return dict(w.split("=", 1) for w in words)
def parse_status(text):
    blocks = []
    for l in text.splitlines():
        w = l.split()
        if not w: continue
        if w[0] == "START": blocks.append({"gen": int(kv(w[1:])["peer_group_gen"]), "format": int(kv(w[1:])["report_format"]), "time": float(kv(w[1:])["sample_time"]), "window": 0.0, "addrs": {}, "ended": False}); cur = None
        elif w[0] == "A":
            k = kv(w[2:]); cur = {"main": k["main"] == "1", "clock": k["clock"], "gm": k["gm"], "steps": k["steps"], "age": float(k["record_age"]), "ports": {}, "W": None}
            blocks[-1]["addrs"][w[1]] = cur
        elif w[0] == "P":
            k = kv(w[3:]); cur["ports"][w[2]] = {"principal": k["principal"] == "1", "last": None if k["last"] == "-" else float(k["last"]),
                "n": {x: int(k[x]) for x in ("annc", "sync", "flup", "sgnl", "mgmt", "other", "sync_lost", "flup_lost")}}
        elif w[0] == "W": cur["W"] = {x: float(v) for x, v in kv(w[1:]).items()}; blocks[-1]["window"] = cur["W"]["window"]
        elif w[0] == "END": blocks[-1]["ended"] = True
    return blocks
# the counts of an address in a reply, summed over its PTP ports
def total(block, address):
    a = block["addrs"].get(address)
    if a is None: return None
    t = {}
    for p in a["ports"].values():
        for k, v in p["n"].items(): t[k] = t.get(k, 0) + v
    return t

# Run one case: start a new NQPTP, give it a "T" message with the two addresses, and then, for
# "duration" seconds (three, unless said otherwise), send it
#  * an Announce every 0.25 seconds from the main address, carrying clock id "main_clock", and naming
#    "announce_gm" as the grandmaster (or "main_clock" itself if that is None);
#  * if followups_from is not None, a Sync and a Follow_Up every 0.125 seconds, from the address
#    followups_from, carrying clock id "followup_clock", starting 0.3 seconds in.
# "t_id" is the clock id to put in the "T" message ("-" for unknown, None to leave it out).
# Returns the text that NQPTP logged and the time, after the first Announce, at which the wake-up
# Announce messages were seen to have been sent (None if they were not).
# "extra_args" are further command line arguments for NQPTP.
# Each message type in "other_types" is also sent from the followups_from address every 0.125 seconds.
# If "switch_gm" is a pair (seconds, id), the Announce messages name that clock as the grandmaster
# from that many seconds in. The Follow_Up messages carry on as before.
# "also_announce_gm" is the grandmaster that those further Announce messages name, if it is to be
# different from the main address's.
# "tlv_fn", if given, is a function from the time in seconds to the (indicator, phase change) pair for
# the TLV in the Follow_Up messages sent from the followups_from address.
# If "announce_also_from" is given, the Announce messages are also sent from that address, carrying
# the same clock id and grandmaster.
# "verbosity" is the debug verbosity option for NQPTP, or None for none.
# If "followup_also_from" is given, the same Sync and Follow_Up messages are also sent from that address.
def run(name, followups_from, t_id=None, followup_clock=CLOCK, main_clock=CLOCK, announce_gm=None,
        duration=3.0, extra_args=(), followup_also_from=None, other_types=(), verbosity="-vvv", announce_also_from=None, switch_gm=None, also_announce_gm=None, tlv_fn=None, gap=None, commands=(), silent=False, quiet=None, addresses=None, second_stream=None, extra_ports=(), watch_name=None, watch_commands=()):
    # start from a new NQPTP every time, so that nothing is left over from the last case
    subprocess.run(["pkill", "-x", "nqptp"]); time.sleep(0.5)
    log = open(LOG, "wb")
    d = subprocess.Popen([BINARY] + ([verbosity] if verbosity else []) + list(extra_args), stdout=log, stderr=subprocess.STDOUT)
    waited = 0
    while not os.path.exists(SOCK) and waited < 30:
        time.sleep(0.1); waited += 1
    # act as Shairport Sync: say hello, give the timing peer list ("T"), and say that play is starting ("B")
    c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); c.connect(SOCK)
    c.sendall(b"HELLO 1 /test-first-announce\n"); print(name, "hello:", c.recv(100).strip())
    c.sendall(b"T " + (t_id + " " if t_id else "").encode() + " ".join(addresses if addresses else [SRC, SRC2]).encode() + b"\n"); c.sendall(b"B\n"); time.sleep(0.3)
    # a watcher, if wanted: a second connection that only looks at the status of the first
    global WATCH_HELLO, WATCH_STATUS
    w = None; WATCH_HELLO = None; WATCH_STATUS = []
    watch_commands = list(watch_commands)
    if watch_name is not None:
        w = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); w.connect(SOCK)
        w.sendall(("WATCH 1 " + watch_name + "\n").encode()); WATCH_HELLO = w.recv(100).decode().strip()
    # a raw socket, so that the packets can be given the source addresses and ports that we want
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    global RUN_T0
    t0 = RUN_T0 = time.time(); n = 0; next_announce = 0.0; next_sync = 0.0; woken_at = None
    commands = list(commands)
    while time.time() - t0 < duration:
        now = time.time() - t0
        global SIGNALING_NOW
        SIGNALING_NOW = now
        while commands and now >= commands[0][0]:
            c.sendall(commands.pop(0)[1])
        while w is not None and watch_commands and now >= watch_commands[0][0]:
            w.sendall(watch_commands.pop(0)[1])
        while extra_ports and now >= extra_ports[0][0]:  # a single Announce from a further PTP port
            raw.sendto(udp_from_src(320, ptp(11, 64, n, main_clock, announce_gm, port=extra_ports[0][1])), ("127.0.0.1", 0))
            extra_ports = extra_ports[1:]
        if silent or (quiet is not None and quiet[0] <= now < quiet[1]):
            next_announce = next_sync = now  # no catching up afterwards
            time.sleep(0.005); continue
        if now >= next_announce:
            gm_now = switch_gm[1] if (switch_gm is not None and now >= switch_gm[0]) else announce_gm
            raw.sendto(udp_from_src(320, ptp(11, 64, n, main_clock, gm_now)), ("127.0.0.1", 0))
            if announce_also_from is not None:
                raw.sendto(udp_from_src(320, ptp(11, 64, n, followup_clock, also_announce_gm if also_announce_gm is not None else gm_now), announce_also_from), ("127.0.0.1", 0))
            if second_stream is not None:  # a second PTP port, with its own Announce clock information
                raw.sendto(udp_from_src(320, ptp(11, 64, n, main_clock, gm_now, port=second_stream[0], priority1=second_stream[1])), ("127.0.0.1", 0))
            n += 1; next_announce += 0.25
        if followups_from is not None and now >= 0.3 and now >= next_sync and not (gap is not None and gap[0] <= now < gap[1]):
            for a in [followups_from] + ([followup_also_from] if followup_also_from else []):
                raw.sendto(udp_from_src(319, ptp(0, 44, n, followup_clock), a), ("127.0.0.1", 0))
                raw.sendto(udp_from_src(320, ptp(8, 90, n, followup_clock, tlv=tlv_fn(now) if tlv_fn else None), a), ("127.0.0.1", 0))
            if second_stream is not None:
                raw.sendto(udp_from_src(319, ptp(0, 44, n, followup_clock, port=second_stream[0]), followups_from), ("127.0.0.1", 0))
                raw.sendto(udp_from_src(320, ptp(8, 90, n, followup_clock, port=second_stream[0]), followups_from), ("127.0.0.1", 0))
            for other_type in other_types:
                raw.sendto(udp_from_src(319, ptp(other_type, 44, n, followup_clock), followups_from), ("127.0.0.1", 0))
            next_sync += 0.125
        # note when NQPTP says that it has sent the wake-up Announce messages
        if woken_at is None and b"Send awaken Announce" in open(LOG, "rb").read():
            woken_at = time.time() - t0
        time.sleep(0.005)
    # collect the replies to any "S" commands
    global STATUS
    c.settimeout(0.3); received = b""
    try:
        while True:
            chunk = c.recv(65536)
            if not chunk: break
            received += chunk
    except socket.timeout:
        pass
    STATUS = parse_status(received.decode(errors="replace"))
    if w is not None:
        w.settimeout(0.3); received = b""
        try:
            while True:
                chunk = w.recv(65536)
                if not chunk: break
                received += chunk
        except socket.timeout:
            pass
        WATCH_STATUS = parse_status(received.decode(errors="replace"))
        w.close()
    # closing the control connection makes NQPTP forget the client
    c.close(); time.sleep(0.2); d.terminate(); d.wait()
    return open(LOG, "rb").read().decode(errors="replace"), woken_at

# The cases. Each one checks what NQPTP logged, and "fail" counts the ones that did not turn out as expected.
fail = 0

# Case 1: a silent clock. Only Announce messages arrive, so the clock should be woken, once, after
# five Announces, which is about a second after the first.
text, woken_at = run("no Sync or Follow_Up", None)
print("  woken %.2f s after the first Announce (expected about 1 s)" % (woken_at or -1))
for l in text.splitlines():
    if "awaken" in l.lower() or "First Sync" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and text.count("Attempt to awaken a silent clock") == 1
ok = ok and woken_at is not None and 0.9 <= woken_at <= 1.3 and "First Sync" not in text
print("  PASS" if ok else "  FAIL", "- a silent clock is woken once, after about a second"); fail += not ok

# Case 2: Follow_Ups arrive from the main address, so the clock is not silent and must not be woken.
# The first Follow_Up should be logged once, as coming from the main address.
text, _ = run("Follow_Ups from the main address", SRC)
for l in text.splitlines():
    if "awaken" in l.lower() or "First Sync" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.2 (the main address)") == 1 and text.count("First Sync") == 1
print("  PASS" if ok else "  FAIL", "- no wake-up, and the first Follow_Up is logged once as from the main address"); fail += not ok

# Case 3: Follow_Ups arrive only from the other address. That is enough to stop the wake-up, and the
# first Follow_Up should be logged once as coming from another address.
text, _ = run("Follow_Ups from another address only", SRC2)
for l in text.splitlines():
    if "awaken" in l.lower() or "First Sync" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1 and text.count("First Sync") == 1
ok = ok and text.count("No attempt to awaken clock") == 1
print("  PASS" if ok else "  FAIL", "- no wake-up, and the first Follow_Up is logged once as from another address"); fail += not ok

# Case 4: the "T" message gives the expected clock id, and the other address's messages carry it,
# so they are accepted just as in case 3.
text, _ = run("clock id given, Follow_Ups from another address with that clock id", SRC2, "a81af159aaf20008")
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1 and "dropping" not in text
print("  PASS" if ok else "  FAIL", "- a matching clock id is accepted"); fail += not ok

# Case 5: the other address's messages carry a clock id that is neither the expected one nor the
# main clock's grandmaster. They are ignored, so they do not stop the wake-up. The fact that they
# are being ignored is logged once.
text, woken_at = run("clock id given, Follow_Ups from another address with a different clock id", SRC2, "a81af159aaf20008", bytes.fromhex("320c58bb075c0008"))
for l in text.splitlines():
    if "awaken" in l.lower() or "First Sync" in l or "dropping" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and "First Sync" not in text and text.count("dropping 127.0.0.3/320c58bb075c0008 for") == 1
print("  PASS" if ok else "  FAIL", "- a different clock id is ignored, logged once, and does not stop the wake-up"); fail += not ok

# Case 6: "-" in the "T" message means that the clock id is not known, so nothing is ignored.
text, _ = run("unknown clock id (-), Follow_Ups from another address", SRC2, "-")
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1
print("  PASS" if ok else "  FAIL", "- \"-\" means any clock id is accepted"); fail += not ok

# Case 7: the main clock's Announce messages name another clock as the grandmaster, and the other
# address's messages carry that clock's id. They are accepted.
OTHER = bytes.fromhex("320c58bb075c0008")
text, _ = run("grandmaster is another clock; Follow_Ups from another address carry its identity", SRC2, "a81af159aaf20008", OTHER, CLOCK, OTHER)
for l in text.splitlines():
    if "grandmaster" in l.lower() or "First Sync" in l or "dropping" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1 and "dropping" not in text
print("  PASS" if ok else "  FAIL", "- messages from the main clock's grandmaster are accepted"); fail += not ok

# Case 8: the expected clock id is not the one in the main address's own messages. Messages from the
# main address are never ignored, so the clock is still woken, and the difference is logged once.
text, _ = run("the main address carries a different identity from the expected one", None, "320c58bb075c0008")
for l in text.splitlines():
    if "awaken" in l.lower() or "main address" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and text.count("from the main address 127.0.0.2") == 1 and "dropping" not in text
print("  PASS" if ok else "  FAIL", "- the main address is not ignored, and the difference is logged once"); fail += not ok

# Cases 9 and 10: the "S" command. The test asks for the status after ten seconds.
# From the main address, Announce messages arrive every 0.25 seconds (about 40 in ten seconds).
# From the other address, a Sync and a Follow_Up arrive every 0.125 seconds (about 80 of each).

# Case 9: the status covers both addresses, and the messages are counted.
text, _ = run("status", SRC2, "a81af159aaf20008", duration=10.5, commands=[(10.0, b"S\n")],
              other_types=(12, 13, 1, 9))
r = STATUS[0] if STATUS else None
m, o = (r["addrs"].get(SRC), r["addrs"].get(SRC2)) if r else (None, None)
print("  log:", r)
ok = r is not None and r["ended"] and m is not None and o is not None and list(r["addrs"]) == [SRC, SRC2]
ok = ok and m["main"] and not o["main"] and m["clock"] == "a81af159aaf20008" and o["clock"] == "a81af159aaf20008" and m["gm"] == "a81af159aaf20008" and o["gm"] == "0000000000000000"
ok = ok and m["steps"].isdigit() and o["steps"] == "-" and m["W"] is not None and o["W"] is None
mt, ot = total(r, SRC), total(r, SRC2)
ok = ok and 33 <= mt["annc"] <= 42 and mt["sync"] == 0 and mt["flup"] == 0 and mt["sgnl"] == 0 and mt["mgmt"] == 0 and mt["other"] == 0
ok = ok and ot["annc"] == 0 and 65 <= ot["sync"] <= 82 and 65 <= ot["flup"] <= 82 and ot["sgnl"] >= 65 and ot["mgmt"] >= 65 and 130 <= ot["other"] <= 165
ok = ok and mt["sync_lost"] == 0 and ot["sync_lost"] == 0 and ot["flup_lost"] == 0
# no Follow_Up arrived from the main address, so nothing was timed
ok = ok and m["W"]["samples"] == 0
print("  PASS" if ok else "  FAIL", "- the S reply counts the Announce, Sync and Follow_Up messages from each address"); fail += not ok

# Case 10: an address that carries neither the main clock's identity nor its grandmaster's is not
# relevant, so its messages are discarded, and so not counted, but the main address is still reported.
text, _ = run("status, irrelevant address", SRC2, "a81af159aaf20008", bytes.fromhex("320c58bb075c0008"),
              duration=10.5, commands=[(10.0, b"S\n")])
r = STATUS[0] if STATUS else None
mt, ot = (total(r, SRC), total(r, SRC2)) if r else (None, None)
print("  log:", mt, ot)
ok = r is not None and mt is not None and ot is not None and ot["sync"] == 0 and ot["flup"] == 0 and mt["annc"] > 30
print("  PASS" if ok else "  FAIL", "- messages from an address with an unrelated clock identity are not counted"); fail += not ok

# Case 10a: the same, but the client did not say what the main clock's identity is ("-"). The main
# clock's identity is learned from its own messages, so the unrelated address is still discarded.
text, woken = run("unrelated address, identity not given", SRC2, "-", bytes.fromhex("320c58bb075c0008"),
                  duration=10.5, commands=[(10.0, b"S\n")])
r = STATUS[0] if STATUS else None
ot = total(r, SRC2) if r else None
ok = ot is not None and ot["sync"] == 0 and ot["flup"] == 0 and woken is not None and "First Sync" not in text
print("  PASS" if ok else "  FAIL", "- with \"-\", an address with an unrelated clock identity is still discarded"); fail += not ok

# Case 11: the first Follow_Up from each address is logged, once for each address. Here, Follow_Ups
# come from both the main address and another address. The first one to arrive is logged as the first
# for the client, and the other one is logged as the first from its own address.
text, _ = run("first Follow_Up on each address", SRC2, "a81af159aaf20008", followup_also_from=SRC)
ok = text.count("First Sync") == 2 and text.count("127.0.0.2 (the main address)") == 1
ok = ok and text.count("127.0.0.3 (another address)") == 1
print("  PASS" if ok else "  FAIL", "- the first Follow_Up from each address is logged once"); fail += not ok

# Case 11a: with no timing peers, the reply has no address lines.
text, _ = run("no timing peers", SRC2, "a81af159aaf20008", duration=3.0, commands=[(1.0, b"T\n"), (2.0, b"S\n")])
ok = len(STATUS) == 1 and STATUS[0]["ended"] and STATUS[0]["addrs"] == {}
print("  PASS" if ok else "  FAIL", "- no address lines when there are no timing peers"); fail += not ok

# Case 11b: the status does not depend on the debug verbosity, here none.
text, _ = run("status at the lowest verbosity", SRC2, "a81af159aaf20008", duration=5.0, commands=[(4.0, b"S\n")],
              followup_also_from=SRC, verbosity=None)
r = STATUS[0] if STATUS else None
ok = r is not None and total(r, SRC)["sync"] > 20 and total(r, SRC2)["sync"] > 20 and "First Sync" not in text
print("  PASS" if ok else "  FAIL", "- the status is the same without any debug verbosity"); fail += not ok

# Case 11c: an address that carries the identity of the main clock's grandmaster is counted, but not timed:
# only the main address has a "W" line. Here the main clock is its own grandmaster, and both addresses send
# Announce, Sync and Follow_Up messages with that identity.
text, _ = run("counted addresses", SRC2, "a81af159aaf20008", duration=10.5, commands=[(10.0, b"S\n")],
              followup_also_from=SRC, announce_also_from=SRC2)
r = STATUS[0] if STATUS else None
m, o = (r["addrs"].get(SRC), r["addrs"].get(SRC2)) if r else (None, None)
print("  log:", m, o)
ok = m is not None and o is not None and m["W"] is not None and m["W"]["samples"] > 40 and o["W"] is None
ok = ok and total(r, SRC2)["annc"] > 30 and total(r, SRC2)["sync"] > 65 and o["steps"].isdigit()
print("  PASS" if ok else "  FAIL", "- the main address is timed, and the address of its grandmaster is counted"); fail += not ok

# Case 11d: an address that carries the main clock's identity, where the grandmaster is another clock, is counted too.
text, _ = run("an address of the main clock is counted", SRC2, "a81af159aaf20008", duration=10.5, commands=[(10.0, b"S\n")],
              followup_also_from=SRC, announce_also_from=SRC2, announce_gm=bytes.fromhex("320c58bb075c0008"))
r = STATUS[0] if STATUS else None
m, o = (r["addrs"].get(SRC), r["addrs"].get(SRC2)) if r else (None, None)
ok = m is not None and o is not None and o["W"] is None and total(r, SRC2)["flup"] > 65 and o["gm"] == "320c58bb075c0008"
print("  PASS" if ok else "  FAIL", "- an address of the main clock is counted"); fail += not ok

# Case 11e: the main clock's grandmaster changes while it is being timed. The other address carries
# the main clock's identity, and its Announce messages follow the change.
text, _ = run("grandmaster changes", SRC2, "a81af159aaf20008", duration=10.5, commands=[(10.0, b"S\n")],
              followup_also_from=SRC, announce_also_from=SRC2, switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")))
r = STATUS[0] if STATUS else None
m, o = (r["addrs"].get(SRC), r["addrs"].get(SRC2)) if r else (None, None)
ok = m is not None and o is not None and m["gm"] == "320c58bb075c0008" and o["gm"] == "320c58bb075c0008" and total(r, SRC2)["flup"] > 65
print("  PASS" if ok else "  FAIL", "- an address of the main clock carries on being counted after the grandmaster changes"); fail += not ok

# Case 11f: an address that carries the main clock's identity, but names a different grandmaster from
# the main address's, is shown with its own grandmaster, which shows up the discrepancy.
text, _ = run("an address names a different grandmaster", SRC2, "a81af159aaf20008", duration=10.5, commands=[(10.0, b"S\n")],
              followup_also_from=SRC, announce_also_from=SRC2, also_announce_gm=bytes.fromhex("320c58bb075c0008"))
r = STATUS[0] if STATUS else None
m, o = (r["addrs"].get(SRC), r["addrs"].get(SRC2)) if r else (None, None)
ok = m is not None and o is not None and m["gm"] == "a81af159aaf20008" and o["gm"] == "320c58bb075c0008"
print("  PASS" if ok else "  FAIL", "- a different grandmaster at an address of the main clock is shown"); fail += not ok

# Case 11r: an address that sent no Follow_Ups has none counted, and the main address has no timing samples.
text, _ = run("no Follow_Ups", SRC2, "a81af159aaf20008", duration=5.0, commands=[(4.0, b"S\n")])
r = STATUS[0] if STATUS else None
ok = r is not None and total(r, SRC)["flup"] == 0 and r["addrs"][SRC]["W"]["samples"] == 0
print("  PASS" if ok else "  FAIL", "- nothing is counted or timed for an address that sent no Follow_Ups"); fail += not ok

# Case 11n: a grandmaster clock that has slowed a lot, or stopped, is logged, and smoothing carries on.
def slowed_case(rate, label, duration):
    global ORIGIN_RATE
    ORIGIN_RATE = rate
    text, _ = run(label, SRC, duration=duration)
    ORIGIN_RATE = 1.0
    lines = text.splitlines()
    slowed = [i for i, l in enumerate(lines) if "has slowed or stopped" in l]
    smoothed = [i for i, l in enumerate(lines) if "Smoothed Offset - Offset" in l]
    return text, slowed, smoothed
text, slowed, smoothed = slowed_case(0.7, "clock 30% slow", 7.5)
ok = len(slowed) >= 1 and "advanced 0.70" in text and "The client is active." in text and max(smoothed) > slowed[0]
print("  PASS" if ok else "  FAIL", "- a clock 30% slow is logged, and smoothing carries on"); fail += not ok
text, slowed, smoothed = slowed_case(0.0, "clock stopped", 7.5)
ok = len(slowed) >= 1 and "advanced 0.00" in text and max(smoothed) > slowed[0]
print("  PASS" if ok else "  FAIL", "- a stopped clock is logged, and smoothing carries on"); fail += not ok
text, slowed, smoothed = slowed_case(0.85, "clock 15% slow", 7.5)
ok = len(slowed) == 0
print("  PASS" if ok else "  FAIL", "- a clock 15% slow is not logged as slowed"); fail += not ok

# Case 11v: when Follow_Ups come back, the change in the clock offset while they were missing is logged.
# Here the clock lost 25 milliseconds during the gap.
ORIGIN_JUMP_AT = 3.0; ORIGIN_JUMP_NS = int(-25e6)
text, _ = run("clock offset changes in a gap", SRC, duration=8.0, gap=(2.0, 5.5))
ORIGIN_JUMP_AT = None; ORIGIN_JUMP_NS = 0
lines = text.splitlines()
for l in lines:
    if "changed by" in l: print("  log:", l.strip()[:200])
ok = sum("are back." in l for l in lines) == 1 and sum(bool(re.search(r"The clock offset changed by -2[45]\.\d+ milliseconds in that time\.", l)) for l in lines) == 1
print("  PASS" if ok else "  FAIL", "- the change in the clock offset while Syncs were missing is logged when they are back"); fail += not ok

# Case 11o: Syncs that disappear for a while are logged once, and again when they are back.
text, _ = run("Follow_Ups disappear", SRC, duration=8.0, gap=(2.0, 5.5))
lines = text.splitlines()
for l in lines:
    if "disappeared" in l or "are back" in l or "none for" in l or "was " in l and "seconds ago" in l: print("  log:", l.strip()[:200])
ok = sum("have disappeared." in l for l in lines) == 1 and sum("are back." in l for l in lines) == 1
ok = ok and any(re.search(r"The last was 2\.\d+ seconds ago", l) for l in lines) and any(re.search(r"There were none for 3\.\d+ seconds", l) for l in lines)
print("  PASS" if ok else "  FAIL", "- Syncs that disappear are logged once, and again when they are back"); fail += not ok

# Case 11p: an "E" is logged, and monitoring carries on: the packets are still handled and counted.
text, _ = run("E is logged only", SRC, duration=6.0, commands=[(2.0, b"E\n"), (5.0, b"S\n")])
lines = text.splitlines()
e = [i for i, l in enumerate(lines) if "An 'E' command was received." in l]
ok = len(e) == 1 and any("Smoothed Offset - Offset" in l for l in lines[e[0]:])
ok = ok and len(STATUS) == 1 and total(STATUS[0], SRC)["sync"] > 20
print("  PASS" if ok else "  FAIL", "- an E is logged, and monitoring carries on"); fail += not ok

# Case 11q: after a gap in the messages, the time since the latest message grows and then returns to nothing, and
# the counts carry on from where they were. The window is the time since the previous "S".
text, _ = run("gap in messages", SRC, duration=36.0, quiet=(6.0, 24.0), commands=[(5.5, b"S\n"), (23.0, b"S\n"), (35.0, b"S\n")])
ok = len(STATUS) == 3
if ok:
    p = [list(x["addrs"][SRC]["ports"].values())[0] for x in STATUS]
    print("  log:", [x["window"] for x in STATUS], [q["last"] for q in p], [q["n"]["sync"] for q in p])
    ok = p[0]["last"] < 1.0 and 16.0 < p[1]["last"] < 19.0 and p[2]["last"] < 1.0
    ok = ok and 0 <= p[1]["n"]["sync"] - p[0]["n"]["sync"] <= 6 and p[2]["n"]["sync"] > p[1]["n"]["sync"] + 50
    ok = ok and 17.0 < STATUS[1]["window"] < 18.0 and 11.5 < STATUS[2]["window"] < 12.5 and 5.0 < STATUS[0]["window"] < 6.5
print("  PASS" if ok else "  FAIL", "- the time since the latest message, and the window, are reported"); fail += not ok

# Case 11x: a grandmaster change at the main address is logged at debug level 1.
ORIGIN_JUMP_AT = 4.0; ORIGIN_JUMP_NS = int(-3.7e9)
text, _ = run("grandmaster change at level 1", SRC, duration=7.0, verbosity="-v", switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")))
ORIGIN_JUMP_AT = None; ORIGIN_JUMP_NS = 0
lines = text.splitlines()
for l in lines:
    if "grandmaster has changed" in l: print("  log:", l.strip()[:200])
ok = sum(bool(re.search(r"The grandmaster has changed from a81af159aaf20008 to 320c58bb075c0008\.", l)) for l in lines) == 1
print("  PASS" if ok else "  FAIL", "- a grandmaster change at the main address is logged at level 1"); fail += not ok

# Case 11y: an address can send from more than one PTP port. Each has its own line in the status, and the one with
# the best clock information, the principal, provides the timing and is marked. At first the principal is the first
# stream seen, and the lowest PTP port number settles a tie.
for second_p1, expected_principal, label in ((250, "32915", "equal clock information"), (200, "32918", "better clock information")):
    text, _ = run("two PTP ports, " + label, SRC, duration=10.5, verbosity="-v", commands=[(10.0, b"S\n")],
                  second_stream=(32918, second_p1))
    ports = STATUS[0]["addrs"][SRC]["ports"] if STATUS else {}
    print("  log:", {k: (v["principal"], v["n"]["sync"]) for k, v in ports.items()})
    other = "32918" if expected_principal == "32915" else "32915"
    ok = sorted(ports) == ["32915", "32918"] and ports[expected_principal]["principal"] and not ports[other]["principal"]
    ok = ok and all(v["n"]["sync"] > 60 and v["n"]["flup"] > 60 for v in ports.values())
    switched = [l for l in text.splitlines() if "The principal clock at 127.0.0.2 is now PTP port 32918, not 32915." in l]
    ok = ok and (len(switched) == 1) == (expected_principal == "32918")
    print("  PASS" if ok else "  FAIL", "- with two PTP ports, the principal is marked (" + label + ")"); fail += not ok

# Case 12: a window. The timing measures are for the time since the previous "S", and the counts are cumulative.
text, _ = run("windows", SRC, duration=9.0, commands=[(3.0, b"S\n"), (7.0, b"S\n")])
ok = len(STATUS) == 2
if ok:
    a0, a1 = STATUS[0]["addrs"][SRC], STATUS[1]["addrs"][SRC]
    print("  log:", STATUS[1]["window"], a0["W"], a1["W"], total(STATUS[0], SRC), total(STATUS[1], SRC))
    ok = 3.8 < STATUS[1]["window"] < 4.2 and a0["W"]["samples"] > 10 and 24 <= a1["W"]["samples"] <= 34
    ok = ok and a1["W"]["jitter_max"] >= a1["W"]["jitter_mean"] >= 0 and a1["W"]["diff_max"] >= a1["W"]["diff_mean"]
    ok = ok and total(STATUS[1], SRC)["sync"] > total(STATUS[0], SRC)["sync"] + 25 and total(STATUS[1], SRC)["sync_lost"] == 0
print("  PASS" if ok else "  FAIL", "- the timing measures cover the window, and the counts are cumulative"); fail += not ok

# Case 12d: "S keep" looks without starting a new window: the samples carry on adding up, and the window is not restarted.
text, _ = run("S keep", SRC, duration=9.0, commands=[(3.0, b"S\n"), (5.0, b"S keep\n"), (7.0, b"S keep\n"), (8.5, b"S\n")])
ok = len(STATUS) == 4
if ok:
    w = [x["addrs"][SRC]["W"]["samples"] for x in STATUS]
    print("  log:", [x["window"] for x in STATUS], w)
    ok = w[1] > 10 and w[2] > w[1] + 10 and w[3] > w[2] and 3.8 < STATUS[2]["window"] < 4.2 and 5.3 < STATUS[3]["window"] < 5.7
print("  PASS" if ok else "  FAIL", "- S keep does not start a new window"); fail += not ok

# Case 12e: a watcher, a second connection that says WATCH and the name of an existing client, can ask for the
# status, with or without starting a new window, and can do nothing else. It does not disturb the client it watches.
text, _ = run("watcher", SRC, duration=9.0, watch_name="/test-first-announce",
              commands=[(5.0, b"S\n"), (8.5, b"S\n")],
              watch_commands=[(3.0, b"S keep\n"), (6.0, b"T\n"), (7.0, b"S keep\n"), (7.5, b"S\n")])
ok = WATCH_HELLO is not None and WATCH_HELLO.startswith("OK 1 smi") and len(WATCH_STATUS) == 3 and len(STATUS) == 2
if ok:
    ws = [x["addrs"][SRC]["W"]["samples"] for x in WATCH_STATUS]
    print("  log:", ws, [x["addrs"][SRC]["W"]["samples"] for x in STATUS], [x["gen"] for x in WATCH_STATUS + STATUS])
    # the watcher's first look is before the owner's first S, so it does not restart anything; the owner's S at 5 is
    # the first start of a window, and the watcher's S at 7.5 restarts it, so the owner's second S only sees 1 second
    ok = ws[0] > 10 and 12 <= ws[1] <= 20 and ws[2] > ws[1] and STATUS[1]["addrs"][SRC]["W"]["samples"] < 12
    ok = ok and all(x["gen"] == 1 for x in WATCH_STATUS + STATUS) and list(WATCH_STATUS[1]["addrs"]) == [SRC, SRC2]
    ok = ok and "unrecognised command" in text
    # with no window started, the window is the time since monitoring began
    ok = ok and abs(WATCH_STATUS[0]["window"] - WATCH_STATUS[0]["addrs"][SRC]["age"]) < 0.1
print("  PASS" if ok else "  FAIL", "- a watcher can look, and can not change the timing peers"); fail += not ok
text, _ = run("watcher, no such client", SRC, duration=1.0, watch_name="/no-such-client")
ok = WATCH_HELLO == "ERR none"
print("  PASS" if ok else "  FAIL", "- a watcher needs an existing client"); fail += not ok

# Case 12f: the START line has the report format, the peer group generation and the time since NQPTP started.
text, _ = run("START line", SRC, duration=6.0, commands=[(2.0, b"S\n"), (5.0, b"S keep\n")])
ok = len(STATUS) == 2 and all(x["format"] == 1 and x["gen"] == 1 for x in STATUS)
if ok:
    print("  log:", [x["time"] for x in STATUS])
    ok = 1.5 < STATUS[0]["time"] < 6.0 and 2.7 < STATUS[1]["time"] - STATUS[0]["time"] < 3.3
print("  PASS" if ok else "  FAIL", "- the START line gives the format, the generation and the sample time"); fail += not ok

# Case 12a: the generation goes up with every "T", a kept address keeps its age, an address that was dropped and
# then came back starts again, and an address that has sent nothing is reported with a hyphen for its PTP port.
text, _ = run("peer group changes", SRC, duration=9.0, commands=[
    (3.0, b"S\n"), (3.5, ("T " + SRC + " " + SRC2 + "\n").encode()), (4.0, b"S\n"),
    (4.5, ("T " + SRC + "\n").encode()), (5.0, b"S\n"), (5.5, ("T " + SRC + " " + SRC2 + "\n").encode()), (8.0, b"S\n")])
ok = len(STATUS) == 4
if ok:
    g = [x["gen"] for x in STATUS]
    print("  log:", g, [list(x["addrs"]) for x in STATUS], [{k: v["age"] for k, v in x["addrs"].items()} for x in STATUS])
    ok = g[1] == g[0] + 1 and g[2] == g[1] + 1 and g[3] == g[2] + 1
    ok = ok and list(STATUS[0]["addrs"]) == [SRC, SRC2] and list(STATUS[2]["addrs"]) == [SRC]
    ok = ok and STATUS[1]["addrs"][SRC]["age"] > STATUS[0]["addrs"][SRC]["age"] and STATUS[3]["addrs"][SRC]["age"] > 7.0
    ok = ok and STATUS[3]["addrs"][SRC2]["age"] < 2.8 and list(STATUS[0]["addrs"][SRC2]["ports"]) == ["-"]
    ok = ok and STATUS[0]["addrs"][SRC2]["ports"]["-"]["last"] is None and STATUS[0]["addrs"][SRC2]["ports"]["-"]["n"]["sync"] == 0
print("  PASS" if ok else "  FAIL", "- generation, age and silent addresses"); fail += not ok

# Case 12b: Syncs and Follow_Ups missing from the sequence numbers are counted, whatever the debug level.
text, _ = run("missing messages", SRC, duration=10.5, gap=(4.0, 6.0), verbosity=None, commands=[(10.0, b"S\n")])
t = total(STATUS[0], SRC) if STATUS else None
print("  log:", t)
ok = t is not None and 6 <= t["sync_lost"] <= 9 and 6 <= t["flup_lost"] <= 9
print("  PASS" if ok else "  FAIL", "- missing Syncs and Follow_Ups are counted"); fail += not ok

# Case 12c: when there are more PTP ports than there is room for, the one that has been silent longest is replaced,
# and this is logged whatever the debug level. An address can have ten.
text, _ = run("too many PTP ports", SRC, duration=5.0, verbosity=None, commands=[(4.0, b"S\n")],
              extra_ports=[(0.5 + 0.1 * i, 40001 + i) for i in range(10)])
ports = STATUS[0]["addrs"][SRC]["ports"] if STATUS else {}
print("  log:", sorted(ports))
ok = len(ports) == 10 and "40001" not in ports and "40010" in ports and "32915" in ports
ok = ok and "The record of PTP port 40001 at 127.0.0.2, silent for" in text and "is replaced by that of PTP port 40010." in text
print("  PASS" if ok else "  FAIL", "- the PTP port silent for longest is replaced when there is no room"); fail += not ok

sys.exit(fail)  # zero if every case passed
