"""Linux Root: arm capture before targets exist, then verify first packets and PID restarts."""
import argparse
from collections import Counter
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


def worker(port, token):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        # The very first operation after socket creation sends application startup traffic.
        sock.sendto(token.encode(), ("127.0.0.1", port))
        sock.settimeout(5)
        assert sock.recv(4096) == (token + "-reply").encode()
        print(os.getpid(), flush=True)
        sys.stdin.readline()  # Keep the socket available for best-effort UID attribution.


def check(core):
    assert os.geteuid() == 0, "Root required"
    with tempfile.TemporaryDirectory() as base, socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server:
        server.bind(("127.0.0.1", 0))
        server.settimeout(5)
        session = Path(base) / "capture"
        session.mkdir()
        capture = subprocess.Popen([core, "capture", str(session), "12000", "uids:12000,12001",
                                    "17", str(socket.if_nametoindex("lo")), "0"],
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        children, expected, pids = [], [], []
        try:
            ready = json.loads(capture.stdout.readline())
            assert ready["event"] == "ready", ready
            # No target process has existed when ready is observed.
            for round_id in range(3):
                current = []
                for index, uid in enumerate([12000, 12000, 12001, 12002]):
                    token = f"startup-{round_id}-{index}"
                    proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()),
                                             "--worker", str(server.getsockname()[1]), "--token", token],
                                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                                            user=uid, group=uid, extra_groups=[])
                    children.append(proc)
                    current.append(proc)
                    data, addr = server.recvfrom(4096)
                    assert data == token.encode()
                    server.sendto((token + "-reply").encode(), addr)
                    pids.append(int(proc.stdout.readline()))
                    if uid != 12002:
                        expected += [token.encode(), (token + "-reply").encode()]
                time.sleep(0.4)
                for proc in current:
                    proc.communicate("exit\n", timeout=5)
                    assert proc.returncode == 0
            output, _ = capture.communicate("STOP\n", timeout=12)
            stats = [json.loads(line) for line in output.splitlines()][-1]
            assert capture.returncode == 0 and stats["event"] == "stopped", stats
            assert stats["written"] == len(expected) and stats["unavailableTargetPids"] == 0, stats
            assert stats["up"] == stats["down"] == 9, stats
            actual = []
            with (session / "capture_0001.pcap").open("rb") as file:
                assert len(file.read(24)) == 24
                while header := file.read(16):
                    packet = file.read(struct.unpack("<IIII", header)[2])
                    actual.append(packet[(packet[0] & 15) * 4 + 8:])
            assert Counter(actual) == Counter(expected), (actual, expected)
            assert len(set(pids)) == 12, "all launches use new PIDs"
            audit = [json.loads(line) for line in (session / "attribution.jsonl").read_text().splitlines()]
            assert {row["uid"] for row in audit} == {12000, 12001}, audit
            print("PASS: capture ready before launch; 18 startup/reply packets across 3 launches; "
                  "same-UID child included; different UID excluded; all PIDs changed")
        finally:
            for proc in [capture, *children]:
                if proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("core", nargs="?")
    parser.add_argument("--worker", type=int)
    parser.add_argument("--token")
    args = parser.parse_args()
    if args.worker is not None:
        worker(args.worker, args.token)
    else:
        check(str(Path(args.core).resolve()))
