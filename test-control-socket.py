#!/usr/bin/env python3
"""Regression test for NQPTP's control socket (the Unix-domain control connection).

It drives the socket directly, so it needs no AirPlay sender and no PTP traffic.

    sudo ./test-control-socket.py [./nqptp]

Exits non-zero on failure.
"""
import mmap
import os
import signal
import socket
import struct
import subprocess
import sys
import time

SOCKET_PATH = "/var/run/nqptp/control"
SHM_SIZE = 88            # sizeof(struct shm_structure)
VERSION_OFF = 0          # uint16_t version
MAIN_OFF = 8             # shm_structure_set main
SECONDARY_OFF = 48       # shm_structure_set secondary
SMI_VERSION = 12
PEER_IP = "192.168.1.209"
PREFIX = "/nqptp-ctest-"

failures = []


def check(ok, description):
    print("  %s  %s" % ("ok  " if ok else "FAIL", description))
    if not ok:
        failures.append(description)
    return ok


def shm_path(name):
    return "/dev/shm/" + name.lstrip("/")


def connect():
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(5)
    # when many connections are made at once, the listen queue can be full for a moment
    attempts = 0
    connected = False
    while not connected:
        try:
            s.connect(SOCKET_PATH)
            connected = True
        except BlockingIOError:
            attempts += 1
            if attempts > 500:
                raise
            time.sleep(0.01)
    return s


def read_line(s, timeout=5):
    """One line (without its newline), '' if the peer closed, None on timeout."""
    s.settimeout(timeout)
    data = b""
    try:
        while not data.endswith(b"\n"):
            c = s.recv(1)
            if not c:
                return data.decode() if data else ""
            data += c
    except socket.timeout:
        return None
    return data.rstrip(b"\n").decode()


def is_closed(s, timeout=1.0):
    """True if the peer has closed the connection (we read EOF or get a reset)."""
    s.settimeout(timeout)
    try:
        while True:
            c = s.recv(4096)
            if not c:
                return True
    except socket.timeout:
        return False
    except OSError:
        return True


def hello(name, version="1"):
    s = connect()
    s.sendall(("HELLO %s %s\n" % (version, name)).encode())
    return s, read_line(s)


def region(name):
    fd = os.open(shm_path(name), os.O_RDWR)
    try:
        return mmap.mmap(fd, SHM_SIZE)
    finally:
        os.close(fd)


def poison(name, value):
    r = region(name)
    for which in (MAIN_OFF, SECONDARY_OFF):
        struct.pack_into("<Q", r, which, value)
    r.flush()
    r.close()


def master_clock(name):
    with open(shm_path(name), "rb") as f:
        return struct.unpack_from("<Q", f.read(SHM_SIZE), MAIN_OFF)[0]


def version(name):
    with open(shm_path(name), "rb") as f:
        return struct.unpack_from("<H", f.read(SHM_SIZE), VERSION_OFF)[0]


def exists(name):
    return os.path.exists(shm_path(name))


def wait_until(predicate, timeout=3.0):
    end = time.time() + timeout
    while time.time() < end:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


LOG_PATH = "/tmp/nqptp-control-test.log"


def log_text():
    with open(LOG_PATH, errors="replace") as f:
        return f.read()


def start_daemon(binary):
    d = subprocess.Popen([binary, "-vv"], stdout=open(LOG_PATH, "wb"), stderr=subprocess.STDOUT)
    if not wait_until(lambda: os.path.exists(SOCKET_PATH) or d.poll() is not None, 3):
        pass
    if d.poll() is not None:
        sys.exit("nqptp exited immediately:\n" + log_text())
    time.sleep(0.2)
    return d


def main():
    binary = sys.argv[1] if len(sys.argv) > 1 else "./nqptp"
    if os.geteuid() != 0:
        sys.exit("must run as root: nqptp binds PTP ports 319/320")

    for f in os.listdir("/dev/shm"):
        if f.startswith(PREFIX.lstrip("/")):
            os.unlink("/dev/shm/" + f)

    daemon = start_daemon(binary)
    try:
        A, B, C = PREFIX + "a", PREFIX + "b", PREFIX + "c"

        print("the socket:")
        st = os.stat(SOCKET_PATH)
        check(st.st_mode & 0o777 == 0o666, "the socket file is mode 0666 (is %o)" % (st.st_mode & 0o777))

        print("a client says HELLO:")
        sa, reply = hello(A)
        check(reply == "OK 1 smi%d" % SMI_VERSION, "reply is \"OK 1 smi%d\" (got %r)" % (SMI_VERSION, reply))
        check(exists(A), "the shared memory interface exists when the reply arrives")
        check(os.stat(shm_path(A)).st_mode & 0o777 == 0o644, "it is mode 0644")
        check(version(A) == SMI_VERSION, "it carries SMI version %d" % SMI_VERSION)

        print("commands:")
        sa.sendall(("T %s\nB\n" % PEER_IP).encode())
        time.sleep(0.2)
        poison(A, 0xAAAAAAAAAAAAAAAA)
        sa.sendall(b"E\nP\n")
        time.sleep(0.2)
        check(master_clock(A) == 0xAAAAAAAAAAAAAAAA, "E and P leave the master clock alone")
        sa.sendall(b"T\n")  # stop timing
        time.sleep(0.2)
        check(master_clock(A) == 0, "a bare T through the connection clears the client's clock")

        print("a second connection for the same name:")
        s2, reply = hello(A)
        check(reply == "ERR in-use", "is refused (got %r)" % reply)
        check(is_closed(s2), "and closed")
        poison(A, 0xAAAAAAAAAAAAAAAA)
        sa.sendall(b"B\n")
        time.sleep(0.1)
        check(exists(A) and master_clock(A) == 0xAAAAAAAAAAAAAAAA, "the owner is undisturbed")

        print("the old UDP control port:")
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            u.bind(("127.0.0.1", 9000))
            check(True, "is not in use: nothing is listening on port 9000")
        except OSError as e:
            check(False, "port 9000 is in use (%s)" % e)
        finally:
            u.close()

        sb, reply = hello(B)
        poison(B, 0xBBBBBBBBBBBBBBBB)
        print("closing a connection:")
        sb.close()
        check(wait_until(lambda: not exists(B)), "removes the client's shared memory interface")
        sb, reply = hello(B)
        check(reply == "OK 1 smi%d" % SMI_VERSION, "and the name can be used again at once (got %r)" % reply)
        sb.close()

        print("a client that is killed:")
        child = subprocess.Popen([sys.executable, "-c", (
            "import socket,time\n"
            "s=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)\n"
            "s.connect(%r)\n"
            "s.sendall(b'HELLO 1 %s\\n')\n"
            "print(s.recv(64).decode().strip(), flush=True)\n"
            "time.sleep(60)\n") % (SOCKET_PATH, C)], stdout=subprocess.PIPE)
        line = child.stdout.readline().decode().strip()
        check(line.startswith("OK 1") and exists(C), "had its interface created")
        child.kill()
        child.wait()
        check(wait_until(lambda: not exists(C)), "has its interface removed")

        print("bad HELLOs:")
        cases = [
            ("a name with no slash", "HELLO 1 nqptp-x\n", "ERR name"),
            ("a name with two slashes", "HELLO 1 /a/b\n", "ERR name"),
            ("a lone slash", "HELLO 1 /\n", "ERR name"),
            ("a name of 64 characters", "HELLO 1 /" + "x" * 63 + "\n", "ERR name"),
            ("a name with a control character", "HELLO 1 /ab\x01c\n", "ERR name"),
            ("an unknown version", "HELLO 2 /x\n", "ERR version"),
            ("no version or name", "HELLO\n", "ERR protocol"),
            ("an extra word", "HELLO 1 /x extra\n", "ERR protocol"),
            ("a command before HELLO", "T\n", "ERR protocol"),
        ]
        for what, text, expected in cases:
            s = connect()
            s.sendall(text.encode("latin-1"))
            reply = read_line(s)
            check(reply == expected and is_closed(s), "%s: %r then closed (got %r)" % (what, expected, reply))
            s.close()
        check(not [f for f in os.listdir("/dev/shm") if f.startswith("ab") or f == "x"],
              "none of them created an interface")
        check(daemon.poll() is None, "nqptp is still running")

        print("framing:")
        s = connect()
        s.sendall(b"HEL")
        time.sleep(0.1)
        s.sendall(("LO 1 %s2\r\n" % A).encode())
        reply = read_line(s)
        check(reply == "OK 1 smi%d" % SMI_VERSION, "a HELLO in pieces, ending CR LF, is accepted (got %r)" % reply)
        s.sendall(b"T\nB\nE\n")
        time.sleep(0.1)
        check(not is_closed(s, 0.3), "several commands in one write are accepted")
        s.close()
        wait_until(lambda: not exists(A + "2"))

        s, reply = hello(A + "3")
        s.sendall(b"x" * 4200)
        check(is_closed(s, 2), "a line over 4096 bytes closes the connection")
        s.close()
        s, reply = hello(A + "3")
        s.sendall(b"T\0T\n")
        check(is_closed(s, 2), "a line containing a NUL closes the connection")
        s.close()
        s, reply = hello(A + "3")
        s.sendall(b"Q\n" * 20)
        check(is_closed(s, 2), "20 unrecognised commands close the connection")
        s.close()
        s, reply = hello(A + "3")
        s.sendall(b"Q\nB\nTT\nT 1.2.3.4\n")
        time.sleep(0.2)
        check(not is_closed(s, 0.3), "a few unrecognised commands do not")
        s.close()

        print("timing peer lists:")
        s, reply = hello(A + "4")
        def count(text):
            return log_text().count(text)
        a1, a2, a3, a4 = "10.0.0.1", "10.0.0.2", "10.0.0.3", "fe80::1"
        s.sendall(("T %s %s\n" % (a1, a2)).encode())
        time.sleep(0.2)
        check(count("create record for ip: %s," % a1) == 1, "T creates a record for the first address")
        check(count("create record for ip: %s," % a2) == 1, "and for the others, which are only watched for Follow_Ups")
        s.sendall(("T %s %s %s\n" % (a1, a3, a2)).encode())
        time.sleep(0.2)
        check(count("create record for ip: %s," % a1) == 1 and count("Keep the clock record for %s." % a1) >= 1 and
              count("create record for ip: %s," % a3) == 1 and count("create record for ip: %s," % a2) == 1,
              "a new list with the same first address keeps its record, and a new address gets one")
        s.sendall(("T %s %s\n" % (a2, a1)).encode())
        time.sleep(0.2)
        check(count("create record for ip: %s," % a2) == 1 and count("Delete the clock record for %s." % a1) == 0 and
              count("Delete the clock record for %s." % a3) == 1,
              "a new first address that was already listed is kept, as is an old one that is still listed")
        s.sendall(("T %s\n" % a2).encode())
        time.sleep(0.2)
        check(count("Delete the clock record for %s." % a1) == 1, "an address that is no longer listed has its record deleted")
        s.sendall(("T  %s   %s\n" % (a4, a2)).encode())
        time.sleep(0.2)
        check(count("create record for ip: %s," % a4) == 1 and count("Delete the clock record for %s." % a2) == 0,
              "repeated spaces are tolerated, and an IPv6 address is accepted")
        s.sendall(("T 0123456789abcdef %s %s\n" % (a1, a3)).encode())
        time.sleep(0.2)
        check(count("Monitor clock at %s." % a1) >= 1 and count("create record for ip: %s," % a3) == 2,
              "a clock id may come first in a T message, and is not taken for an address")
        s.sendall(("T - %s\n" % a1).encode())
        time.sleep(0.2)
        check(count("Delete the clock record for %s." % a3) == 2 and count("create record for ip: 0123456789abcdef") == 0,
              "\"-\" may stand for an unknown clock id")
        s.sendall(b"T\n")
        time.sleep(0.2)
        check(count("Delete the clock record") == 5 and count("Clear timing peer group.") >= 1,
              "a bare T clears the group")
        s.sendall(("T %s\n" % a1).encode())
        time.sleep(0.2)
        check(count("create record for ip: %s," % a1) == 3, "and after that the old information is gone")
        many = " ".join("10.1.%d.%d" % (i // 200, i % 200 + 1) for i in range(100))
        s.sendall(("T %s\n" % many).encode())
        time.sleep(0.3)
        check(count("is too long. Ignoring the excess") >= 1 and daemon.poll() is None,
              "a list with more addresses than there are clock records is handled")
        longline = "T " + " ".join("2001:db8::%x" % i for i in range(1, 250))
        check(len(longline) > 512 and len(longline) < 4000, "(a %d byte line)" % len(longline))
        s.sendall((longline + "\n").encode())
        time.sleep(0.3)
        check(not is_closed(s, 0.3), "a line of that length is accepted")
        s.close()
        s = connect()
        junk = os.urandom(1 << 20)
        try:
            s.sendall(junk)
        except OSError:
            pass
        s.close()
        time.sleep(0.3)
        check(daemon.poll() is None, "a megabyte of junk does not trouble nqptp")

        print("a connection that never says HELLO:")
        s = connect()
        t0 = time.time()
        closed = is_closed(s, 6)
        waited = time.time() - t0
        check(closed and 2.5 < waited < 4.5, "is closed after about 3 seconds (%.1f s)" % waited)
        s.close()

        sa.close()
        wait_until(lambda: not exists(A))

        print("limits:")
        idle = []
        for i in range(32):
            idle.append(connect())
        extra = connect()
        reply = read_line(extra, 2)
        check(reply == "ERR busy" or (reply == "" and is_closed(extra)),
              "the 33rd connection is refused (got %r)" % reply)
        extra.close()
        for s in idle:
            s.close()
        time.sleep(0.3)
        clients = []
        names = [PREFIX + "n%02d" % i for i in range(16)]
        ok = 0
        for n in names:
            s, reply = hello(n)
            if reply == "OK 1 smi%d" % SMI_VERSION:
                ok += 1
            clients.append(s)
        check(ok == 16, "16 clients can be served (got %d)" % ok)
        s17, reply = hello(PREFIX + "n16")
        check(reply == "ERR failed", "the 17th gets ERR failed (got %r)" % reply)
        s17.close()
        clients[0].close()
        check(wait_until(lambda: not exists(names[0])), "and a slot is freed when a client leaves")
        s17, reply = hello(PREFIX + "n16")
        check(reply == "OK 1 smi%d" % SMI_VERSION, "so the 17th can then be served (got %r)" % reply)
        clients.append(s17)
        for s in clients[1:]:
            s.close()
        wait_until(lambda: not any(exists(n) for n in names))

        print("nqptp goes away (killed):")
        s, reply = hello(A + "k")
        daemon.kill()
        daemon.wait()
        check(is_closed(s, 2), "the client sees the connection close")
        s.close()
        check(exists(A + "k") and os.path.exists(SOCKET_PATH),
              "(a killed nqptp leaves its interface and its socket file behind)")

        print("nqptp starts again, with the old socket file and interface in place:")
        daemon = start_daemon(binary)
        s, reply = hello(A + "k")
        check(reply == "OK 1 smi%d" % SMI_VERSION, "a client can say HELLO (got %r)" % reply)
        check(version(A + "k") == SMI_VERSION and master_clock(A + "k") == 0,
              "to a fresh interface")

        print("nqptp stops cleanly (SIGTERM):")
        daemon.send_signal(signal.SIGTERM)
        daemon.wait(timeout=5)
        check(is_closed(s, 2), "the client sees the connection close")
        check(not os.path.exists(SOCKET_PATH), "the socket file is removed")
        check(not exists(A + "k"), "the interface is removed")
        s.close()
    finally:
        if daemon.poll() is None:
            daemon.kill()
            daemon.wait()
        for f in os.listdir("/dev/shm"):
            if f.startswith(PREFIX.lstrip("/")):
                os.unlink("/dev/shm/" + f)

    if failures:
        print("\nFAILED: %d check(s):" % len(failures))
        for f in failures:
            print("   ", f)
        sys.exit(1)
    print("\nall checks passed")


main()
