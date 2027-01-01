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
        duration=3.0, extra_args=(), followup_also_from=None, other_types=(), verbosity="-vvv", announce_also_from=None, switch_gm=None, also_announce_gm=None, tlv_fn=None, gap=None, commands=(), silent=False, quiet=None, addresses=None, second_stream=None):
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
    if "awaken" in l.lower() or "First Follow_Up" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and text.count("Attempt to awaken a silent clock") == 1
ok = ok and woken_at is not None and 0.9 <= woken_at <= 1.3 and "First Follow_Up" not in text
print("  PASS" if ok else "  FAIL", "- a silent clock is woken once, after about a second"); fail += not ok

# Case 2: Follow_Ups arrive from the main address, so the clock is not silent and must not be woken.
# The first Follow_Up should be logged once, as coming from the main address.
text, _ = run("Follow_Ups from the main address", SRC)
for l in text.splitlines():
    if "awaken" in l.lower() or "First Follow_Up" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.2 (the main address)") == 1 and text.count("First Follow_Up") == 1
print("  PASS" if ok else "  FAIL", "- no wake-up, and the first Follow_Up is logged once as from the main address"); fail += not ok

# Case 3: Follow_Ups arrive only from the other address. That is enough to stop the wake-up, and the
# first Follow_Up should be logged once as coming from another address.
text, _ = run("Follow_Ups from another address only", SRC2)
for l in text.splitlines():
    if "awaken" in l.lower() or "First Follow_Up" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1 and text.count("First Follow_Up") == 1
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
    if "awaken" in l.lower() or "First Follow_Up" in l or "dropping" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and "First Follow_Up" not in text and text.count("dropping 127.0.0.3/320c58bb075c0008 for") == 1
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
    if "grandmaster" in l.lower() or "First Follow_Up" in l or "dropping" in l: print("  log:", l.strip())
ok = "Send awaken" not in text and text.count("is from 127.0.0.3 (another address)") == 1 and "dropping" not in text
print("  PASS" if ok else "  FAIL", "- messages from the main clock's grandmaster are accepted"); fail += not ok

# Case 8: the expected clock id is not the one in the main address's own messages. Messages from the
# main address are never ignored, so the clock is still woken, and the difference is logged once.
text, _ = run("the main address carries a different identity from the expected one", None, "320c58bb075c0008")
for l in text.splitlines():
    if "awaken" in l.lower() or "main address" in l: print("  log:", l.strip())
ok = text.count("Send awaken Announce") == 1 and text.count("from the main address 127.0.0.2") == 1 and "dropping" not in text
print("  PASS" if ok else "  FAIL", "- the main address is not ignored, and the difference is logged once"); fail += not ok

# Cases 9 and 10: the --statistics option. The first report comes ten seconds after NQPTP starts,
# and covers the messages that arrived in that time -- which is a little less than ten seconds of
# the messages that the test sends, because it starts sending after NQPTP has been started.
# From the main address, Announce messages arrive every 0.25 seconds (about 40 in ten seconds).
# From the other address, a Sync and a Follow_Up arrive every 0.125 seconds (about 80 of each).
# A report is a table. Each row is: clock id, grandmaster id, steps removed, "*" if it is the main address, address, then the Announce, Sync, FollowUp, Signaling, Management and Other counts. Returns the row for an address.
def statistics_row(text, address):
    for l in text.splitlines():
        m = re.search(r"(?:^|\s)([0-9a-f]{16})\s+([0-9a-f]{16})\s+(\d+|-)\s+(\*)?(\d+\.\d+\.\d+\.\d+)\s+(\d+|-)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)(?:\s+\|\s+(-?\d+\.\d|-)\s+(\d+\.\d|-))?\s*$", l)
        if m and m.group(5) == address:
            return {"clock": m.group(1), "grandmaster": m.group(2), "steps": m.group(3),
                    "main": m.group(4) is not None, "port": m.group(6), "n": [int(m.group(i)) for i in range(7, 13)],
                    "offset": m.group(13), "jitter": m.group(14)}
    return None

# Case 9: the statistics are reported for both addresses, and the messages are counted.
text, _ = run("statistics", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"],
              other_types=(12, 13, 1, 9))
for l in text.splitlines():
    if "Clock ID" in l or "127.0.0." in l and l.rstrip()[-1:].isdigit() and "nqptp-message" not in l: print("  log:", l.strip())
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
ok = m is not None and o is not None and text.count(" Address ") == 1 and any(l.endswith("\" --") for l in text.splitlines()) and "FLUP" in text and "Ignored" not in text and "MGMT" in text
ok = ok and m["steps"].isdigit() and o["steps"] == "-" and m["main"] and m["clock"] == "a81af159aaf20008" and not o["main"] and o["clock"] == "a81af159aaf20008" and m["grandmaster"] == "a81af159aaf20008" and o["grandmaster"] == "0000000000000000"
ok = ok and 33 <= m["n"][0] <= 41 and m["n"][1:] == [0, 0, 0, 0, 0]
# no Follow_Up arrived from the main address, so its offset and jitter are hyphens, not left-over values
ok = ok and m["offset"] == "-" and m["jitter"] == "-"
ok = ok and o["n"][0] == 0 and 65 <= o["n"][1] <= 82 and 65 <= o["n"][2] <= 82 and o["n"][3] >= 65 and o["n"][4] >= 65 and 130 <= o["n"][5] <= 165
print("  PASS" if ok else "  FAIL", "- --statistics reports the Announce, Sync and Follow_Up messages from each address"); fail += not ok

# Case 10: an address that carries neither the main clock's identity nor its grandmaster's is not
# relevant, so it is not reported, but the main address still is.
text, _ = run("statistics, irrelevant address", SRC2, "a81af159aaf20008", bytes.fromhex("320c58bb075c0008"),
              duration=11.0, extra_args=["--statistics"])
o, m = statistics_row(text, SRC2), statistics_row(text, SRC)
print("  row:", o, m)
ok = o is None and m is not None and m["main"]
print("  PASS" if ok else "  FAIL", "- an address with an unrelated clock identity is not reported"); fail += not ok

# Case 10a: the same, but the client did not say what the main clock's identity is ("-"). The main
# clock's identity is learned from its own messages, so the unrelated address is still discarded.
text, woken = run("unrelated address, identity not given", SRC2, "-", bytes.fromhex("320c58bb075c0008"),
                  duration=11.0, extra_args=["--statistics"])
o, m = statistics_row(text, SRC2), statistics_row(text, SRC)
ok = o is None and m is not None and woken is not None and "First Follow_Up" not in text
print("  PASS" if ok else "  FAIL", "- with \"-\", an address with an unrelated clock identity is still discarded"); fail += not ok

# Case 11: the first Follow_Up from each address is logged, once for each address. Here, Follow_Ups
# come from both the main address and another address. The first one to arrive is logged as the first
# for the client, and the other one is logged as the first from its own address.
text, _ = run("first Follow_Up on each address", SRC2, "a81af159aaf20008", followup_also_from=SRC)
ok = text.count("First Follow_Up") == 2 and text.count("127.0.0.2 (the main address)") == 1
ok = ok and text.count("127.0.0.3 (another address)") == 1
print("  PASS" if ok else "  FAIL", "- the first Follow_Up from each address is logged once"); fail += not ok

# Case 11a: if there is nothing to report -- no client has any address -- there is no "--" line.
# NQPTP is started with --statistics, but no client is created, so the first report is empty.
subprocess.run(["pkill", "-x", "nqptp"]); time.sleep(0.5)
log = open(LOG, "wb")
d = subprocess.Popen([BINARY, "-vv", "--statistics"], stdout=log, stderr=subprocess.STDOUT)
time.sleep(9.5); d.terminate(); d.wait()
text = open(LOG, "rb").read().decode(errors="replace")
ok = not any(l.endswith("\" --") for l in text.splitlines()) and "Address" not in text
print("  PASS" if ok else "  FAIL", "- no \"--\" line when there is nothing to report"); fail += not ok

# Case 11b: with --statistics, the statistics and the "--" divider are logged whatever the debug
# verbosity, here none. The other messages, such as the first Follow_Up, are still debug messages.
text, _ = run("statistics at the lowest verbosity", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"],
              followup_also_from=SRC, verbosity=None)
ok = statistics_row(text, SRC) is not None and statistics_row(text, SRC2) is not None
ok = ok and "First Follow_Up" not in text and any(l.strip().endswith("--") for l in text.splitlines())
print("  PASS" if ok else "  FAIL", "- only the statistics are logged without any debug verbosity"); fail += not ok

# Case 11c: an address that carries the identity of the main clock's grandmaster is timed, like the
# main address, though its timing is not used: the table shows how its offset compares with the main
# address's, and its jitter. Here the main clock is its own grandmaster, and both addresses send
# Announce, Sync and Follow_Up messages with that identity.
text, _ = run("timed addresses", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"],
              followup_also_from=SRC, announce_also_from=SRC2)
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
print("  row:", m, o)
ok = m is not None and o is not None and m["offset"] == "-" and m["jitter"] != "-" and o["offset"] != "-" and o["jitter"] != "-"
print("  PASS" if ok else "  FAIL", "- the main address and its grandmaster's address are timed and compared"); fail += not ok

# Case 11d: an address that carries the main clock's identity, where the grandmaster is another clock,
# is timed too, like the main address, as the main clock's own addresses are all timed.
text, _ = run("an address of the main clock is timed", SRC2, "a81af159aaf20008", duration=11.0,
              extra_args=["--statistics"], followup_also_from=SRC, announce_also_from=SRC2, announce_gm=bytes.fromhex("320c58bb075c0008"))
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
print("  row:", m, o)
ok = m is not None and o is not None and m["offset"] == "-" and o["offset"] != "-" and o["jitter"] != "-"
print("  PASS" if ok else "  FAIL", "- an address of the main clock is timed"); fail += not ok

# Case 11e: the main clock's grandmaster changes while it is being timed. The other address carries
# the main clock's identity, and its Announce messages follow the change, so it carries on being timed.
text, _ = run("grandmaster changes", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"],
              followup_also_from=SRC, announce_also_from=SRC2, switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")))
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
print("  row:", m, o)
ok = m is not None and o is not None and m["grandmaster"] == "320c58bb075c0008" and o["grandmaster"] == "320c58bb075c0008" and o["offset"] != "-"
print("  PASS" if ok else "  FAIL", "- an address of the main clock carries on being timed after the grandmaster changes"); fail += not ok

# Case 11f: an address that carries the main clock's identity, but names a different grandmaster from
# the main address's, is shown with its own grandmaster, which shows up the discrepancy.
text, _ = run("an address names a different grandmaster", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"],
              followup_also_from=SRC, announce_also_from=SRC2, also_announce_gm=bytes.fromhex("320c58bb075c0008"))
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
print("  row:", m, o)
ok = m is not None and o is not None and m["grandmaster"] == "a81af159aaf20008" and o["grandmaster"] == "320c58bb075c0008" and o["offset"] != "-"
print("  PASS" if ok else "  FAIL", "- a different grandmaster at an address of the main clock is shown"); fail += not ok

# Case 11j: the Follow_Up Information TLV is logged when it is first seen, and when the grandmaster
# changes, along with the change in the offset that was measured. Here the main clock's grandmaster
# changes after four seconds, and from then on the Follow_Up messages have a different time base
# indicator and a last grandmaster phase change of 1.5 seconds (that is, 1.5e9 * 65536, in the format of the field).
phase = (int(1.5e9 * 65536)).to_bytes(12, "big")
ORIGIN_JUMP_AT = 4.0; ORIGIN_JUMP_NS = int(-3.7e9)  # the new grandmaster's clock is 3.7 seconds behind
text, _ = run("TLV logging", SRC2, "a81af159aaf20008", duration=7.0, followup_also_from=SRC, announce_also_from=SRC2,
              switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")),
              tlv_fn=lambda now: (0, bytes(12)) if now < 4.0 else (2, phase, int(100e-6 * 2**41)))
tl = [l for l in text.splitlines() if "Follow_Up TLV:" in l and "0x" in l]
gl = [l for l in text.splitlines() if "Grandmaster change:" in l and "0x" not in l]
for l in ([l for l in text.splitlines() if "nothing of interest" in l] + tl + gl)[:6]: print("  log:", l.strip()[:230])
ok = sum("nothing of interest" in l for l in text.splitlines()) >= 1 and not any(" first " in l for l in tl)
ok = ok and any(" 2 " in l and "1.500000" in l for l in tl)
ok = ok and any("a81af159aaf20008 320c58bb075c0008" in l for l in gl)
ok = ok and sum("Follow_Up TLV: Grandmaster" in l for l in text.splitlines()) == 1
ok = ok and sum("Grandmaster change: Clock ID" in l for l in text.splitlines()) == 1
# the two addresses of the same clock measured the same change, the 100 ppm rate offset is plausible, and
# the 1.5 s phase change does not match the change in the offset (which is a few seconds)
lines = text.splitlines()
ok = ok and any("The grandmaster changed at" in l for l in lines) and any(re.search(r"as -3\.[67]\d+ s", l) and "We measured" in l for l in lines)
ok = ok and any("The sender gave a phase change of 1.500000 s." in l for l in lines) and any("That is not close." in l for l in lines)
ok = ok and any(re.search(r"The two differ by -5\.[12]\d+ s", l) for l in lines)
ok = ok and any("could drift" in l and "microseconds" in l for l in lines)
print("  PASS" if ok else "  FAIL", "- the Follow_Up Information TLV is logged at a change of grandmaster, with the measured offset change"); fail += not ok

# Case 11k: a phase change equal to the measured change in the offset (3.7 seconds here) is reported as close.
text, _ = run("TLV checks", SRC2, "a81af159aaf20008", duration=7.0, followup_also_from=SRC, announce_also_from=SRC2,
              switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")),
              tlv_fn=lambda now: (0, bytes(12)) if now < 4.0 else (2, int(-3.7e9 * 65536).to_bytes(12, "big", signed=True), int(500e-6 * 2**41)))
tl = [l for l in text.splitlines() if "Follow_Up TLV:" in l and "0x" in l]
for l in tl[:3]: print("  log:", l.strip()[:230])
lines = text.splitlines()
ok = any("The sender gave a phase change of -3.700000 s." in l for l in lines) and any("That is close." in l for l in lines)
ok = ok and any("The two differ by" in l for l in lines)
print("  PASS" if ok else "  FAIL", "- a phase change that matches the measured difference is reported as close"); fail += not ok

ORIGIN_JUMP_AT = None

# Case 11r: the offset and jitter are hyphens for an address that sent no Follow_Ups.
text, _ = run("no correction without Follow_Ups", SRC2, "a81af159aaf20008", duration=11.0, extra_args=["--statistics"])
m = statistics_row(text, SRC2)
ok = m is not None and m["offset"] == "-" and m["jitter"] == "-"
print("  PASS" if ok else "  FAIL", "- hyphens for an address that sent no Follow_Ups"); fail += not ok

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

# Case 11p: an "E" is logged, and monitoring carries on: the packets are still handled and the statistics still logged.
text, _ = run("E is logged only", SRC, duration=12.0, extra_args=["--statistics"], commands=[(2.0, b"E\n")])
lines = text.splitlines()
e = [i for i, l in enumerate(lines) if "An 'E' command was received." in l]
ok = len(e) == 1 and "Statistics for client" not in text and any("Smoothed Offset - Offset" in l for l in lines[e[0]:])
ok = ok and statistics_row(text, SRC) is not None
print("  PASS" if ok else "  FAIL", "- an E is logged, and monitoring carries on"); fail += not ok

# Case 11q: if no PTP message at all arrives in an interval, no table is logged. "..." is logged instead,
# and nothing more until a message arrives. The next interval starts with the first message after the gap.
text, _ = run("nothing received", SRC, duration=11.0, extra_args=["--statistics"], silent=True)
lines = text.splitlines()
ok = not any(l.strip().endswith("...") for l in lines) and statistics_row(text, SRC) is None and not any(l.strip().endswith("--") for l in lines)
print("  PASS" if ok else "  FAIL", "- with no messages from the start, nothing is logged, not even the dots"); fail += not ok
text, _ = run("gap in messages", SRC, duration=36.0, extra_args=["--statistics"], quiet=(6.0, 24.0))
lines = text.splitlines()
dots = [i for i, l in enumerate(lines) if l.strip().endswith("...")]
dividers = [i for i, l in enumerate(lines) if l.strip().endswith("--")]
ok = len(dots) == 1 and len(dividers) == 2 and dividers[0] < dots[0] < dividers[1]
rows = [statistics_row(l, SRC) for l in lines]
rows = [r for r in rows if r is not None]
ok = ok and len(rows) == 2 and 55 <= rows[1]["n"][2] <= 90
print("  log:", dots, dividers, [r["n"] for r in rows])
print("  PASS" if ok else "  FAIL", "- after a gap, logging resumes with an interval that starts at the first message"); fail += not ok

# Case 11t: the columns after Other, with the vertical bar that begins them, need -vv.
text, _ = run("columns after Other at -v", SRC, duration=11.0, extra_args=["--statistics"], verbosity="-v")
lines = [l for l in text.splitlines() if "nqptp.c:" in l and ("ANNC" in l or SRC in l)]
ok = len(lines) == 2 and all("|" not in l and "Jitter" not in l for l in lines) and lines[0].rstrip().endswith("Other")
print("  PASS" if ok else "  FAIL", "- at -v the line ends with the Other column"); fail += not ok
text, _ = run("columns after Other at -vv", SRC, duration=11.0, extra_args=["--statistics"], verbosity="-vv")
lines = [l for l in text.splitlines() if "ANNC" in l]
ok = len(lines) == 1 and "Other  |  Offset-uS  Jitter-uS" in lines[0]
print("  PASS" if ok else "  FAIL", "- at -vv the line continues with a bar, Offset-uS and Jitter-uS"); fail += not ok

# Case 11s: a "--" line separates a table that has more than one row from the tables before and after it,
# and there is none between tables that each have one row.
def table_shape(text):
    shape = ""
    for l in text.splitlines():
        if l.strip().endswith("--"): shape += "-"
        elif statistics_row(l, SRC) is not None or statistics_row(l, SRC2) is not None: shape += "R"
    return shape
text, _ = run("single-row tables", SRC, duration=31.0, extra_args=["--statistics"], addresses=[SRC])
shape = table_shape(text)
ok = shape == "RRR"
print("  log:", shape)
print("  PASS" if ok else "  FAIL", "- no dividers between single-row tables"); fail += not ok
text, _ = run("single then multi", SRC, duration=21.5, extra_args=["--statistics"], addresses=[SRC],
              commands=[(12.0, ("T " + SRC + " " + SRC2 + "\n").encode())])
shape = table_shape(text)
ok = shape == "R-RR-"
print("  log:", shape)
print("  PASS" if ok else "  FAIL", "- a divider before and after a multi-row table that follows a single-row one"); fail += not ok
text, _ = run("multi then single", SRC, duration=21.5, extra_args=["--statistics"],
              commands=[(12.0, ("T " + SRC + "\n").encode())])
shape = table_shape(text)
ok = shape == "RR-R"
print("  log:", shape)
print("  PASS" if ok else "  FAIL", "- a divider between a multi-row table and a single-row one that follows"); fail += not ok

# Case 11u: the TLVs of Signaling messages are logged at debug level 3 when first seen from an address and
# when they change, not every time. Here a gPTP capable TLV (802.1AS subtype 4) says that its message
# interval is -3 and, after 3 seconds, 127.
def signaling_tlv(now):
    interval = 0xFD if now < 3.0 else 0x7F
    return struct.pack(">HH", 3, 10) + bytes.fromhex("0080c2") + bytes.fromhex("000004") + bytes([interval, 0, 0, 0])
SIGNALING_TLV = signaling_tlv
text, _ = run("signaling TLV", SRC, duration=6.0, other_types=(12,))
SIGNALING_TLV = None
lines = text.splitlines()
rows = [l for l in lines if "Signaling TLV: 0x0003" in l]
for l in rows: print("  log:", l.strip()[:200])
ok = len(rows) == 2 and "00-80-c2" in rows[0] and "FD000000" in rows[0] and "7F000000" in rows[1]
ok = ok and sum("gPTP capable: message interval -3." in l for l in lines) == 1 and sum("gPTP capable: message interval 127." in l for l in lines) == 1
ok = ok and sum("Signaling TLV: Type" in l for l in lines) == 1
print("  PASS" if ok else "  FAIL", "- Signaling TLVs are logged when first seen and when they change"); fail += not ok

# Case 11w: a Signaling message with an 802.1AS Message Interval Request is logged at debug level 3 for the main address.
def interval_tlv(now):
    interval = 0xFD if now < 3.0 else 0x01
    return struct.pack(">HH", 3, 12) + bytes.fromhex("0080c2") + bytes.fromhex("000002") + bytes([0x80, interval, 0x80, 3, 0, 0])
SIGNALING_TLV = interval_tlv
text, _ = run("message interval request", SRC, duration=6.0, other_types=(12,), verbosity="-vvv")
SIGNALING_TLV = None
lines = text.splitlines()
for l in lines:
    if "asks for" in l: print("  log:", l.strip()[:200])
ok = sum("asks for a Sync interval of 0.125 seconds." in l for l in lines) == 1 and sum("asks for a Sync interval of 2.000 seconds." in l for l in lines) == 1
print("  PASS" if ok else "  FAIL", "- an interval request is logged at level 3"); fail += not ok
SIGNALING_TLV = interval_tlv
text, _ = run("message interval request, -vv", SRC, duration=6.0, other_types=(12,), verbosity="-vv")
SIGNALING_TLV = None
ok = not any("asks for a Sync interval" in l for l in text.splitlines())
print("  PASS" if ok else "  FAIL", "- an interval request is not logged at level 2"); fail += not ok

# Case 11x: a grandmaster change at the main address is logged at debug level 1.
ORIGIN_JUMP_AT = 4.0; ORIGIN_JUMP_NS = int(-3.7e9)
text, _ = run("grandmaster change at level 1", SRC, duration=7.0, verbosity="-v", switch_gm=(4.0, bytes.fromhex("320c58bb075c0008")))
ORIGIN_JUMP_AT = None; ORIGIN_JUMP_NS = 0
lines = text.splitlines()
for l in lines:
    if "grandmaster has changed" in l: print("  log:", l.strip()[:200])
ok = sum(bool(re.search(r"The grandmaster has changed from a81af159aaf20008 to 320c58bb075c0008\.", l)) for l in lines) == 1
print("  PASS" if ok else "  FAIL", "- a grandmaster change at the main address is logged at level 1"); fail += not ok

# Case 11y: an address can send from more than one PTP port. Each has its own row in the statistics, and the one with
# the best clock information, the principal, provides the timing and is marked. At first the principal is the first
# stream seen, and the lowest PTP port number settles a tie.
for second_p1, expected_principal, label in ((250, "32915", "equal clock information"), (200, "32918", "better clock information")):
    text, _ = run("two PTP ports, " + label, SRC, duration=11.0, extra_args=["--statistics"], verbosity="-v",
                  second_stream=(32918, second_p1))
    rows = [l for l in text.splitlines() if re.search(r"[\s*]127\.0\.0\.2\s+3\d{4}\s", l)]
    for l in rows[:3]: print("  log:", l.strip()[:200])
    starred = [l for l in rows if re.search(r"\*127\.0\.0\.2\s+(\d+)", l)]
    ok = len(rows) >= 2 and len(starred) >= 1
    ok = ok and all(re.search(r"\*127\.0\.0\.2\s+" + expected_principal + r"\s", l) for l in starred)
    ok = ok and any(re.search(r"[\s*]127\.0\.0\.2\s+" + ("32918" if expected_principal == "32915" else "32915") + r"\s", l) for l in rows)
    switched = [l for l in text.splitlines() if "The principal clock at 127.0.0.2 is now PTP port 32918, not 32915." in l]
    ok = ok and (len(switched) == 1) == (expected_principal == "32918" and True)
    print("  PASS" if ok else "  FAIL", "- with two PTP ports, the principal is marked (" + label + ")"); fail += not ok

# Case 12: nothing is reported unless --statistics is given.
text, _ = run("no statistics unless asked for", SRC2, "a81af159aaf20008", duration=9.0)
ok = "Statistics for client" not in text
print("  PASS" if ok else "  FAIL", "- no statistics without the option"); fail += not ok

sys.exit(fail)  # zero if every case passed
