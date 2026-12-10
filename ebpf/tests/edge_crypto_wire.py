"""Run as root inside private mount and network namespaces on a Linux lab host."""
import argparse
import contextlib
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import time

from edge_crypto import install, update


def command(*args):
    return subprocess.check_output(list(map(str, args)), text=True)


def inside(ns, *args):
    return ["nsenter", f"--net=/run/netns/{ns}", *map(str, args)]


def check(pin, work):
    with contextlib.ExitStack() as cleanup:
        for ns in ("client", "server"):
            command("ip", "netns", "add", ns)
            cleanup.callback(command, "ip", "netns", "del", ns)
        command("ip", "link", "add", "enc0", "index", "41", "netns", "client", "type",
                "veth", "peer", "name", "enc0", "index", "42", "netns", "server")
        for ns, index, host, peer in (("client", 41, 1, 2), ("server", 42, 2, 1)):
            ip = ["ip", "-n", ns]
            addr = f"192.0.2.{host}"
            remote = f"192.0.2.{peer}"
            mac = f"02:00:00:00:00:0{host}"
            command(*ip, "link", "add", "plain0", "index", "43", "type", "dummy")
            for dev in ("plain0", "enc0"):
                command(*ip, "link", "set", dev, "address", mac, "up")
            command(*ip, "link", "set", "lo", "up")
            command(*ip, "addr", "add", addr + "/32", "dev", "plain0")
            command(*ip, "route", "add", remote + "/32", "dev", "enc0", "src", addr,
                    "mtu", "1200")
            command(*ip, "neigh", "replace", remote, "dev", "enc0", "lladdr",
                    f"02:00:00:00:00:0{peer}", "nud", "permanent")
            command(*inside(ns, "sysctl", "-qw", "net.ipv4.conf.all.rp_filter=0",
                            "net.ipv4.conf.plain0.rp_filter=0"))
            key = os.urandom(32)
            install(pin, "TX", host, key)
            install(pin, "RX", host, key)
            update(pin / "TX_BINDINGS", struct.pack("=I", index), struct.pack("=Q", host))
            update(pin / "RX_BINDINGS", struct.pack("=QII", peer, index, 0), struct.pack("=I", 43))
            command(*inside(ns, "tc", "qdisc", "add", "dev", "enc0", "clsact"))
            for hook, program in (("egress", "edge_seal"), ("ingress", "edge_open")):
                command(*inside(ns, "tc", "filter", "add", "dev", "enc0", hook,
                                "bpf", "da", "pinned", pin / program))
        command(*inside("client", "ping", "-c", 1, "-W", 2, "192.0.2.2"))
        pem = work / "cert.pem"
        secret = work / "key.pem"
        command("openssl", "req", "-quiet", "-x509", "-nodes", "-newkey", "rsa:2048",
                "-subj", "/CN=server", "-addext", "subjectAltName=IP:192.0.2.2",
                "-keyout", secret, "-out", pem, "-days", 1)
        payload = os.urandom(256 * 1024)
        (work / "payload").write_bytes(payload)
        server = subprocess.Popen(inside("server", "openssl", "s_server", "-quiet", "-WWW",
                                          "-cert", pem, "-key", secret, "-accept", "192.0.2.2:8443"), cwd=work)
        cleanup.callback(server.wait)
        cleanup.callback(server.terminate)
        for _ in range(50):
            if ":8443" in command(*inside("server", "ss", "-ln")):
                break
            time.sleep(0.05)
        response = subprocess.check_output(inside("client", "curl", "--noproxy", "*", "--fail",
                               "--silent", "--show-error", "--max-time", 5, "--cacert", pem,
                               "https://192.0.2.2:8443/payload"))
        assert response == payload
        print("Bidirectional ICMP and verified HTTPS passed through the attached classifiers.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("loader", type=Path)
    parser.add_argument("object", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/sys/fs/bpf") as directory, tempfile.TemporaryDirectory() as work:
        pin = Path(directory)
        command(args.loader.resolve(), args.object.resolve(), pin)
        check(pin, Path(work))
