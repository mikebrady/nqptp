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
# For an Announce, "gm" is the grandmaster identity it names, which defaults to the sender itself.
def ptp(mtype, length, seq, clock=CLOCK, gm=None):
    h = bytearray(length)
    h[0] = 0x10 | mtype
    h[1] = 2
    h[2:4] = struct.pack(">H", length)
    h[20:28] = clock
    h[28:30] = struct.pack(">H", 32915)
    h[30:32] = struct.pack(">H", seq)
    if mtype == 11:
        h[47] = 250; h[52] = 245; h[53:61] = gm if gm else clock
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
# "verbosity" is the debug verbosity option for NQPTP, or None for none.
# If "followup_also_from" is given, the same Sync and Follow_Up messages are also sent from that address.
def run(name, followups_from, t_id=None, followup_clock=CLOCK, main_clock=CLOCK, announce_gm=None,
        duration=3.0, extra_args=(), followup_also_from=None, other_types=(), verbosity="-vv"):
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
    c.sendall(b"T " + (t_id + " " if t_id else "").encode() + SRC.encode() + b" " + SRC2.encode() + b"\n"); c.sendall(b"B\n"); time.sleep(0.3)
    # a raw socket, so that the packets can be given the source addresses and ports that we want
    raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
    raw.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    t0 = time.time(); n = 0; next_announce = 0.0; next_sync = 0.0; woken_at = None
    while time.time() - t0 < duration:
        now = time.time() - t0
        if now >= next_announce:
            raw.sendto(udp_from_src(320, ptp(11, 64, n, main_clock, announce_gm)), ("127.0.0.1", 0)); n += 1; next_announce += 0.25
        if followups_from is not None and now >= 0.3 and now >= next_sync:
            for a in [followups_from] + ([followup_also_from] if followup_also_from else []):
                raw.sendto(udp_from_src(319, ptp(0, 44, n, followup_clock), a), ("127.0.0.1", 0))
                raw.sendto(udp_from_src(320, ptp(8, 90, n, followup_clock), a), ("127.0.0.1", 0))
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

# Cases 9 and 10: the --statistics option. The first report comes eight seconds after NQPTP starts,
# and covers the messages that arrived in that time -- which is a little less than eight seconds of
# the messages that the test sends, because it starts sending after NQPTP has been started.
# From the main address, Announce messages arrive every 0.25 seconds (about 32 in eight seconds).
# From the other address, a Sync and a Follow_Up arrive every 0.125 seconds (about 64 of each).
# A report is a table. Each row is: clock id, grandmaster id, steps removed, "*" if it is the main address, address, then the Announce, Sync, FollowUp, Signaling, Management and Other counts. Returns the row for an address.
def statistics_row(text, address):
    for l in text.splitlines():
        m = re.search(r"(?:^|\s)([0-9a-f]{16})\s+([0-9a-f]{16})\s+(\d+|-)\s+(\*\s+)?(\d+\.\d+\.\d+\.\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s*$", l)
        if m and m.group(5) == address:
            return {"clock": m.group(1), "grandmaster": m.group(2), "steps": m.group(3),
                    "main": m.group(4) is not None, "n": [int(m.group(i)) for i in range(6, 12)]}
    return None

# Case 9: the statistics are reported for both addresses, and the messages are counted.
text, _ = run("statistics", SRC2, "a81af159aaf20008", duration=9.0, extra_args=["--statistics"],
              other_types=(12, 13, 1, 9))
for l in text.splitlines():
    if "Clock ID" in l or "127.0.0." in l and l.rstrip()[-1:].isdigit() and "nqptp-message" not in l: print("  log:", l.strip())
m, o = statistics_row(text, SRC), statistics_row(text, SRC2)
ok = m is not None and o is not None and text.count("Main  Address") == 1 and any(l.endswith("\" --") for l in text.splitlines()) and "FollowUp" in text and "Ignored" not in text and "Management" in text
ok = ok and m["steps"].isdigit() and o["steps"] == "-" and m["main"] and m["clock"] == "a81af159aaf20008" and not o["main"] and o["clock"] == "a81af159aaf20008" and m["grandmaster"] == "a81af159aaf20008" and o["grandmaster"] == "0000000000000000"
ok = ok and 26 <= m["n"][0] <= 33 and m["n"][1:] == [0, 0, 0, 0, 0]
ok = ok and o["n"][0] == 0 and 52 <= o["n"][1] <= 66 and 52 <= o["n"][2] <= 66 and o["n"][3] >= 52 and o["n"][4] >= 52 and 104 <= o["n"][5] <= 132
print("  PASS" if ok else "  FAIL", "- --statistics reports the Announce, Sync and Follow_Up messages from each address"); fail += not ok

# Case 10: an address that carries neither the main clock's identity nor its grandmaster's is not
# relevant, so it is not reported, but the main address still is.
text, _ = run("statistics, irrelevant address", SRC2, "a81af159aaf20008", bytes.fromhex("320c58bb075c0008"),
              duration=9.0, extra_args=["--statistics"])
o, m = statistics_row(text, SRC2), statistics_row(text, SRC)
print("  row:", o, m)
ok = o is None and m is not None and m["main"]
print("  PASS" if ok else "  FAIL", "- an address with an unrelated clock identity is not reported"); fail += not ok

# Case 10a: the same, but the client did not say what the main clock's identity is ("-"). The main
# clock's identity is learned from its own messages, so the unrelated address is still discarded.
text, woken = run("unrelated address, identity not given", SRC2, "-", bytes.fromhex("320c58bb075c0008"),
                  duration=9.0, extra_args=["--statistics"])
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
text, _ = run("statistics at the lowest verbosity", SRC2, "a81af159aaf20008", duration=9.0, extra_args=["--statistics"],
              followup_also_from=SRC, verbosity=None)
ok = statistics_row(text, SRC) is not None and statistics_row(text, SRC2) is not None
ok = ok and "First Follow_Up" not in text and any(l.strip().endswith("--") for l in text.splitlines())
print("  PASS" if ok else "  FAIL", "- only the statistics are logged without any debug verbosity"); fail += not ok

# Case 12: nothing is reported unless --statistics is given.
text, _ = run("no statistics unless asked for", SRC2, "a81af159aaf20008", duration=9.0)
ok = "Statistics for client" not in text
print("  PASS" if ok else "  FAIL", "- no statistics without the option"); fail += not ok

sys.exit(fail)  # zero if every case passed
