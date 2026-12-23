"""Run only inside the test's unshared network namespace."""
import socket
import subprocess
import sys
import time


def ip(*args):
    subprocess.run(["ip", "link", *args], check=True)


def details():
    return subprocess.check_output(["ip", "-d", "link", "show", "br0"], text=True)


assert socket.if_nameindex() == [(1, "lo")]
ip("add", "br0", "address", "02:00:00:00:00:0a", "type", "bridge",
   "stp_state", "1", "priority", "61440")
ip("add", "wire", "type", "veth", "peer", "name", "tap")
ip("set", "wire", "master", "br0")
for name in ("tap", "wire", "br0"):
    ip("set", name, "up")

with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)) as sock:
    sock.bind(("tap", 0))
    sock.settimeout(4)
    # Offer a legacy BPDU first so rapid peers can migrate the link.
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        packet = sock.recv(2048)
        if packet[22:30] == bytes.fromhex("f00002000000000a"):
            sys.stdout.buffer.write(packet[:52])
            sys.stdout.buffer.flush()
            break
    else:
        raise AssertionError(details())

    bpdu = sys.stdin.buffer.read()
    assert len(bpdu) >= 52 and bpdu[19:21] == bytes(2)
    root = bpdu[22:30]
    expected = root[:2].hex() + "." + ":".join(format(b, "x") for b in root[2:])
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        sock.send(bpdu)
        time.sleep(0.05)
        state = details()
        if "designated_root " + expected in state:
            break
    else:
        raise AssertionError(state)

    ip("set", "br0", "type", "bridge", "priority", "4096")
    deadline = time.monotonic() + 5
    while time.monotonic() < deadline:
        packet = sock.recv(2048)
        if (packet[:6] == bytes.fromhex("0180c2000000")
                and packet[22:30] == bytes.fromhex("100002000000000a")):
            sys.stdout.buffer.write(packet)
            break
    else:
        raise AssertionError(details())
