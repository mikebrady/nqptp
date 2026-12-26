#!/usr/bin/env python3
"""Regression test: one nqptp client's control messages must not disturb another's.

This is the bug that multi-client support exists to prevent. Before per-client
state was restored, nqptp parsed the shared memory interface name off the front
of every control message and then discarded it, keeping ONE clock table and ONE
shared memory region for the whole host. A bare "T" (stop timing) -- which
shairport-sync sends when a room leaves an AirPlay 2 group -- ran "delete all
the clocks" and zeroed the master clock that every OTHER instance on the box was
still reading. Those instances stopped playing and never recovered.

The test drives nqptp's control socket directly, so it needs no AirPlay sender and
no PTP traffic. Each client's master clock is poisoned with a distinct value by
mmapping its region, standing in for a clock it had acquired. Then one client
sends the bare "T" a departing room sends, and we check who got cleared.

    sudo ./test-multi-client-isolation.py [./nqptp]

Exits non-zero on failure. Run it against a pre-fix binary and it fails at
"kitchen's master clock survived", which is the regression itself.
"""
import mmap
import os
import socket
import struct
import subprocess
import sys
import time

SOCKET_PATH = "/var/run/nqptp/control"
SHM_SIZE = 88          # sizeof(struct shm_structure)
VERSION_OFF = 0        # uint16_t version
MAIN_OFF = 8           # shm_structure_set main
SECONDARY_OFF = 48     # shm_structure_set secondary
MASTER_CLOCK_ID_OFF = 0  # first field of a shm_structure_set
EXPECTED_SMI_VERSION = 12

KITCHEN = "/nqptp-test-kitchen"
FOYER = "/nqptp-test-foyer"
PEER_IP = "192.168.1.209"

failures = []


def check(ok, description):
    print("  %s  %s" % ("ok  " if ok else "FAIL", description))
    if not ok:
        failures.append(description)
    return ok


class Connections:
    """One control connection per client name, made when the name is first used."""

    def __init__(self):
        self.by_name = {}

    def send(self, message):
        # "<interface name> <command>", as the clients used to send it as a datagram
        name, command = message.split(" ", 1)
        if name not in self.by_name:
            c = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            c.connect(SOCKET_PATH)
            c.sendall(("HELLO 1 %s\n" % name).encode())
            reply = b""
            while not reply.endswith(b"\n"):
                reply += c.recv(64)
            check(reply.startswith(b"OK 1 smi"), "HELLO for %s accepted (got %r)" % (name, reply))
            self.by_name[name] = c
        self.by_name[name].sendall(command.encode() + b"\n")
        time.sleep(0.25)

    def close(self):
        for c in self.by_name.values():
            c.close()


def send(conns, message):
    conns.send(message)


def shm_path(name):
    return "/dev/shm/" + name.lstrip("/")


def open_region(name):
    fd = os.open(shm_path(name), os.O_RDWR)
    try:
        return mmap.mmap(fd, SHM_SIZE)
    finally:
        os.close(fd)


def read_master_clock(name, which=MAIN_OFF):
    with open(shm_path(name), "rb") as f:
        data = f.read(SHM_SIZE)
    return struct.unpack_from("<Q", data, which + MASTER_CLOCK_ID_OFF)[0]


def read_version(name):
    with open(shm_path(name), "rb") as f:
        return struct.unpack_from("<H", f.read(SHM_SIZE), VERSION_OFF)[0]


def poison(name, value):
    """Stand in for a master clock this client had acquired from real PTP traffic."""
    region = open_region(name)
    for which in (MAIN_OFF, SECONDARY_OFF):
        struct.pack_into("<Q", region, which + MASTER_CLOCK_ID_OFF, value)
    region.flush()
    region.close()


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./nqptp"
    if os.geteuid() != 0:
        sys.exit("must run as root: nqptp binds PTP ports 319/320 and creates shared memory")

    for name in (KITCHEN, FOYER):
        if os.path.exists(shm_path(name)):
            os.unlink(shm_path(name))

    daemon = subprocess.Popen([binary, "-vv"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        time.sleep(0.6)
        if daemon.poll() is not None:
            sys.exit("nqptp exited immediately:\n" + daemon.stdout.read().decode())

        sock = Connections()

        print("two clients, each starting timing and playing:")
        for name in (KITCHEN, FOYER):
            send(sock, "%s T %s" % (name, PEER_IP))  # start timing on a peer
            send(sock, "%s B" % name)                # play

        both_exist = all(os.path.exists(shm_path(n)) for n in (KITCHEN, FOYER))
        check(both_exist, "each client got its own named shared memory interface")
        if not both_exist:
            # A pre-fix nqptp ignores the interface name and keeps one region for
            # the whole host. Show what that costs rather than just bailing out.
            shared = "/nqptp"
            if os.path.exists(shm_path(shared)):
                poison(shared, 0xAAAAAAAAAAAAAAAA)
                send(sock, "%s T" % FOYER)  # foyer leaves the group
                clobbered = read_master_clock(shared) == 0
                print("     -> this nqptp keeps ONE region, %s, for every client." % shared)
                print("     -> foyer's departure %s the master clock kitchen was reading."
                      % ("ZEROED" if clobbered else "left"))
            sock.close()
            return

        check(read_version(KITCHEN) == EXPECTED_SMI_VERSION and
              read_version(FOYER) == EXPECTED_SMI_VERSION,
              "both regions carry SMI version %d" % EXPECTED_SMI_VERSION)

        poison(KITCHEN, 0xAAAAAAAAAAAAAAAA)
        poison(FOYER, 0xBBBBBBBBBBBBBBBB)
        check(read_master_clock(KITCHEN) == 0xAAAAAAAAAAAAAAAA and
              read_master_clock(FOYER) == 0xBBBBBBBBBBBBBBBB,
              "the two regions are distinct memory")

        # This is the exact message a room sends as it leaves a group.
        print("foyer leaves the group (bare \"T\"):")
        send(sock, "%s T" % FOYER)

        check(read_master_clock(FOYER) == 0,
              "foyer's own master clock was cleared, as it asked")
        check(read_master_clock(KITCHEN) == 0xAAAAAAAAAAAAAAAA,
              "kitchen's master clock survived -- THE REGRESSION")
        check(read_master_clock(KITCHEN, SECONDARY_OFF) == 0xAAAAAAAAAAAAAAAA,
              "kitchen's secondary record survived too")

        # An "E" (stop) from one client must likewise leave the other alone.
        poison(FOYER, 0xCCCCCCCCCCCCCCCC)
        print("kitchen stops (\"E\"):")
        send(sock, "%s E" % KITCHEN)
        check(read_master_clock(FOYER) == 0xCCCCCCCCCCCCCCCC,
              "foyer untouched by kitchen's stop")

        sock.close()
    finally:
        daemon.terminate()
        try:
            daemon.wait(timeout=5)
        except subprocess.TimeoutExpired:
            daemon.kill()
        for name in (KITCHEN, FOYER):
            if os.path.exists(shm_path(name)):
                os.unlink(shm_path(name))


if __name__ == "__main__":
    main()
    if failures:
        print("\nFAILED: %d check(s): %s" % (len(failures), "; ".join(failures)))
        sys.exit(1)
    print("\nALL MULTI-CLIENT ISOLATION CHECKS PASSED")
