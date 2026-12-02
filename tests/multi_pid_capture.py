"""Linux Root integration check using four separate PIDs under one UID."""

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time


FIXTURE_UID = 12000
ROUNDS = 4


def worker(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        print(sock.getsockname()[1], flush=True)
        for line in sys.stdin:
            for _ in range(ROUNDS):
                sock.sendto(line.strip().encode(), ("127.0.0.1", port))
            print("sent", flush=True)


def process_rule(proc, uid):
    tail = Path(f"/proc/{proc.pid}/stat").read_text().rsplit(")", 1)[1].split()
    return f"{uid}:{proc.pid}:{tail[19]}"


def packet_payloads(session):
    with (session / "capture_0001.pcap").open("rb") as pcap:
        assert len(pcap.read(24)) == 24
        while header := pcap.read(16):
            caplen = struct.unpack("<IIII", header)[2]
            ip = pcap.read(caplen)
            yield ip[(ip[0] & 15) * 4 + 8:]


def check(core, uids):
    assert os.geteuid() == 0, "the AF_PACKET integration check requires Root"
    with tempfile.TemporaryDirectory() as base, socket.socket(
        socket.AF_INET, socket.SOCK_DGRAM
    ) as receiver:
        receiver.bind(("127.0.0.1", 0))
        children = []
        capture = None
        try:
            for uid in uids:
                children.append(subprocess.Popen(
                    [sys.executable, str(Path(__file__).resolve()), "--worker",
                     str(receiver.getsockname()[1])],
                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
                    user=uid, group=uid, extra_groups=[],
                ))
            ports = [int(child.stdout.readline()) for child in children]
            rules = [process_rule(child, uid) for child, uid in zip(children, uids)]
            session = Path(base) / "capture"
            session.mkdir()
            command = [
                core, "capture", str(session), str(FIXTURE_UID), ",".join(rules[:3]), "17",
                str(socket.if_nametoindex("lo")), "0",
            ]
            for invalid in (rules[0] + ",-1", rules[0] + "," + rules[0],
                            ",".join([rules[0], rules[1], rules[2].rsplit(":", 1)[0] + ":1"])):
                bad = command.copy()
                bad[4] = invalid
                result = subprocess.run(bad, capture_output=True, text=True, timeout=10)
                assert result.returncode != 0 and '"event":"ready"' not in result.stdout, result

            capture = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            ready = json.loads(capture.stdout.readline())
            assert ready["event"] == "ready", ready
            time.sleep(0.3)
            expected = []
            for i, (child, port) in enumerate(zip(children, ports)):
                outgoing = f"pid-{i}-out"
                incoming = f"pid-{i}-in"
                child.stdin.write(outgoing + "\n")
                child.stdin.flush()
                assert child.stdout.readline().strip() == "sent"
                for _ in range(ROUNDS):
                    receiver.sendto(incoming.encode(), ("127.0.0.1", port))
                if i < 3:
                    expected.extend([outgoing.encode(), incoming.encode()] * ROUNDS)
            time.sleep(0.4)
            output, _ = capture.communicate(input="STOP\n", timeout=12)
            stopped = [json.loads(line) for line in output.splitlines()][-1]
            assert capture.returncode == 0 and stopped["event"] == "stopped", stopped
            assert stopped["written"] == stopped["up"] + stopped["down"] == len(expected), stopped
            assert stopped["up"] == stopped["down"] == ROUNDS * 3, stopped
            assert sorted(packet_payloads(session)) == sorted(expected)
            audit = [json.loads(line) for line in (session / "attribution.jsonl").read_text().splitlines()]
            for child, uid in zip(children[:3], uids):
                rows = [row for row in audit if row["socketPid"] == child.pid]
                assert len(rows) == 2 * ROUNDS and all(row["uid"] == uid for row in rows)
            assert all(row["socketPid"] != children[3].pid for row in audit)
            print(f"PASS: three PIDs, {len(set(uids[:3]))} selected UIDs, "
                  "24 bidirectional packets, fourth PID excluded, one STOP")
        finally:
            for proc in [capture, *children]:
                if proc is not None and proc.poll() is None:
                    proc.kill()
                    proc.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("core", nargs="?")
    parser.add_argument("--worker", type=int)
    args = parser.parse_args()
    if args.worker is not None:
        worker(args.worker)
    else:
        core = str(Path(args.core).resolve())
        check(core, [FIXTURE_UID] * 4)
        check(core, [FIXTURE_UID, FIXTURE_UID, FIXTURE_UID + 1, FIXTURE_UID])
