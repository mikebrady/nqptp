#!/usr/bin/env python3
"""Test: timing must start, and be right, when a sender's Announce messages are lost.

Made-up Announce and Follow_Up messages are sent to nqptp over the loopback interface from
127.0.0.2, the address being monitored, and 127.0.0.3, which isn't. The master clock that
nqptp publishes in its shared memory interface is then checked.

    sudo ./test-missing-announces.py [./nqptp]

It needs root to open ports 319 and 320 and to send raw packets, and nqptp must not be running
already. Nothing is sent to the network. Exits non-zero on failure.
"""
import os
import socket
import struct
import subprocess
import sys
import time

BINARY = sys.argv[1] if len(sys.argv) > 1 else "./nqptp"
SMI = "/nqptp-test-missing"
MONITORED, OTHER = 2, 3  # the last byte of 127.0.0.x
PHONE = 0x5C3E1B0000000008
GRANDMASTER = 0xAABBCCDDEEFF0008
STRANGER = 0x1122334455660008
FOLLOW_UP, ANNOUNCE = 8, 11

failures = 0


def now_ns():
    return time.clock_gettime_ns(time.CLOCK_MONOTONIC_RAW)


def message(kind, clock, seq, time_ns=0, grandmaster=None):
    m = bytearray(76 if kind == FOLLOW_UP else 64)
    m[0:4] = struct.pack(">BBH", 0x10 | kind, 2, len(m))
    m[20:32] = struct.pack(">QHH", clock, 0x8001, seq & 0xFFFF)
    if kind == FOLLOW_UP:
        m[34:44] = (time_ns // 10**9).to_bytes(6, "big") + struct.pack(">I", time_ns % 10**9)
    else:
        m[47], m[52] = 250, 245
        m[53:61] = struct.pack(">Q", grandmaster or clock)
    return bytes(m)


def run(name, events, duration, expect):
    """events(i, t) gives the (source, message) pairs to send at step i, every 0.125 seconds.
    The pretend clock is OFFSET ahead of this computer's. expect(samples, log) gives the verdict,
    where samples are (seconds, master clock id, error in ms)."""
    global failures
    log_name = "/tmp/nqptp-test-missing.log"
    with open(log_name, "w") as log:
        daemon = subprocess.Popen([BINARY, "-v"], stdout=log, stderr=subprocess.STDOUT)
        try:
            time.sleep(0.5)
            control = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            for command in ("T 127.0.0.2", "B"):
                control.sendto(("%s %s" % (SMI, command)).encode() + b"\0", ("127.0.0.1", 9000))
                time.sleep(0.1)
            raw = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW)
            samples, start, step = [], time.time(), 0
            while time.time() - start < duration:
                t = time.time() - start
                if t >= step * 0.125:
                    for source, m in events(step, t):
                        udp = struct.pack(">HHHH", 320, 320, 8 + len(m), 0) + m
                        ip = struct.pack(">BBHHHBBH4B4B", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                                         127, 0, 0, source, 127, 0, 0, 1)
                        raw.sendto(ip + udp, ("127.0.0.1", 0))
                    step += 1
                with open("/dev/shm" + SMI, "rb") as f:
                    clock, _, offset = struct.unpack_from("=QQQ", f.read(), 8)
                if clock:
                    samples.append((t, clock, ((offset - OFFSET + 2**63) % 2**64 - 2**63) / 1e6))
                time.sleep(0.01)
        finally:
            daemon.terminate()
            daemon.wait()
    with open(log_name) as f:
        ok = expect(samples, f.read())
    print("  %s  %s (%s)" % ("ok  " if ok else "FAIL", name,
                             "clock ready after %.2f s" % samples[0][0] if samples else "no clock"))
    failures += not ok


OFFSET = 10**13


def follow_up(i, clock=PHONE, error_ns=0):
    return message(FOLLOW_UP, clock, i, now_ns() + OFFSET + error_ns)


def good(samples, clock=PHONE, before=2.0):
    return bool(samples) and samples[0][0] < before and samples[-1][1] == clock and \
        abs(samples[-1][2]) < 20


run("with Announces, nothing is assumed",
    lambda i, t: [(MONITORED, follow_up(i))] +
    ([(MONITORED, message(ANNOUNCE, PHONE, i))] if i % 2 == 0 else []),
    3, lambda s, log: good(s, before=0.5) and "Assume" not in log)
run("without Announces, the clock is used after about a second",
    lambda i, t: [(MONITORED, follow_up(i))],
    3, lambda s, log: good(s) and s[0][0] > 0.9)
run("Follow_Ups from another address are used if the monitored address has almost none",
    lambda i, t: [(MONITORED if i == 0 else OTHER, follow_up(i))],
    4, lambda s, log: good(s))
run("an Announce replaces the assumption",
    lambda i, t: [(MONITORED, follow_up(i))] +
    ([(MONITORED, message(ANNOUNCE, PHONE, i, grandmaster=GRANDMASTER))] if i == 20 else []),
    4, lambda s, log: good(s, GRANDMASTER) and s[0][1] == PHONE)
run("another clock at another address is ignored",
    lambda i, t: ([(MONITORED, follow_up(i))] if i == 0 else []) + [(OTHER, follow_up(i, STRANGER))],
    3, lambda s, log: not s)
run("a clock that jumps is not assumed to be good",
    lambda i, t: [(MONITORED, follow_up(i, error_ns=(i % 2) * 3 * 10**9))],
    3, lambda s, log: not s)
run("a stopped clock is not assumed to be good",
    lambda i, t: [(MONITORED, message(FOLLOW_UP, PHONE, i, OFFSET))],
    3, lambda s, log: not s)

print("%d failure(s)" % failures)
sys.exit(1 if failures else 0)
