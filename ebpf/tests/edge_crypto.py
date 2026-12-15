"""Run on Linux with bpftool, libsodium, and a mounted bpffs.

From the repository root, build the client and the Aya test loader:

    cargo xtask build
    cargo build --locked -p nullnet-client --example edge_crypto_probe
    sudo python3 ebpf/tests/edge_crypto.py target/debug/examples/edge_crypto_probe \
        target/bpfel-unknown-none/debug/nullnet-edge-crypto

Each test uses private map entries and removes its bpffs pins on exit.
"""
import argparse
import concurrent.futures
import ctypes
import ctypes.util
import json
from pathlib import Path
import struct
import subprocess
import tempfile


def bpftool(*args):
    return json.loads(subprocess.check_output(["bpftool", "-j", *map(str, args)]))


def install(pin, direction, edge, key, initial=0):
    size = 48 if direction == "TX" else 2096
    value = bytearray(size)
    value[:32] = key
    struct.pack_into("=Q", value, 40, initial)
    update(pin / direction, struct.pack("=Q", edge), value)


def update(path, key, value, flag="noexist"):
    def hex_args(data):
        return [f"{byte:02x}" for byte in data]
    bpftool("map", "update", "pinned", path, "key", "hex", *hex_args(key),
            "value", "hex", *hex_args(value), flag)


def reference(edge, seq, key, plaintext):
    sodium = ctypes.CDLL(ctypes.util.find_library("sodium"))
    header = struct.pack(">QQ", edge, seq)
    nonce = bytes(4) + header[8:]
    encrypted = ctypes.create_string_buffer(len(plaintext) + 16)
    length = ctypes.c_ulonglong()
    result = sodium.crypto_aead_chacha20poly1305_ietf_encrypt(
        encrypted, ctypes.byref(length), plaintext, ctypes.c_ulonglong(len(plaintext)),
        header, ctypes.c_ulonglong(len(header)), None, nonce, key)
    assert result == 0 and length.value == len(plaintext) + 16
    return plaintext[:12] + bytes.fromhex("88b5") + header + encrypted.raw


def run(pin, program, frame):
    with tempfile.TemporaryDirectory() as work:
        source, output = Path(work) / "in", Path(work) / "out"
        source.write_bytes(frame)
        result = bpftool("prog", "run", "pinned", pin / program, "data_in", source,
                         "data_out", output, "data_size_out", 4096)
        return result["retval"], output.read_bytes()


def check(pin):
    key, second_key = bytes(range(32)), bytes(reversed(range(32)))
    edge, other = 731, 732
    install(pin, "TX", edge, key)
    install(pin, "RX", edge, key)
    install(pin, "RX", other, second_key)
    # BPF_PROG_TEST_RUN supplies the loopback interface by default.
    index = struct.pack("=I", 1)
    update(pin / "TX_BINDINGS", index, struct.pack("=Q", edge))
    for generation in (edge, other):
        update(pin / "RX_BINDINGS", struct.pack("=QII", generation, 1, 0), index)

    def packet(size, proto=0x0800):
        return bytes.fromhex("020000000001020000000002") + struct.pack(">H", proto) + bytes(i % 251 for i in range(size))

    for seq, size in enumerate((28, 29, 30, 31, 32, 63, 64, 65, 256, 1024, 1500), 1):
        plain = packet(size, 0x0806 if seq == 1 else 0x0800)
        expected = reference(edge, seq, key, plain)
        status, sealed = run(pin, "edge_seal", plain)
        assert status == 0 and sealed == expected, ("seal", size, status, len(sealed))
        for offset in (21, 29, 30, -1):
            changed = bytearray(sealed)
            changed[offset] ^= 1
            assert run(pin, "edge_open", changed) == (2, changed), ("tamper", size, offset)
        status, opened = run(pin, "edge_open", sealed)
        assert status == 7 and opened == plain, ("open", size, status)
        assert run(pin, "edge_open", sealed) == (2, sealed), ("duplicate", size)
        assert run(pin, "edge_open", plain)[0] == 2

    plain = packet(32)
    wrong = reference(other, 9000, key, plain)
    assert run(pin, "edge_open", wrong) == (2, wrong)
    for seq, expected_status in ((5000, 7), (905, 7), (904, 2), (905, 2), (5001, 7)):
        frame = reference(other, seq, second_key, plain)
        assert run(pin, "edge_open", frame)[0] == expected_status, seq
    parallel = reference(edge, 7000, key, plain)
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(lambda _: run(pin, "edge_open", parallel)[0], range(16)))
        assert sorted(results) == [2] * 15 + [7], results
        writes = list(pool.map(lambda _: run(pin, "edge_seal", plain), range(32)))
    numbers = [int.from_bytes(f[22:30], "big") for status, f in writes if status == 0]
    assert len(set(numbers)) == 32
    for invalid in (packet(1501), packet(32, 0x88b5)):
        assert run(pin, "edge_seal", invalid) == (2, invalid)
    unknown = reference(9999, 1, key, plain)
    assert run(pin, "edge_open", unknown) == (2, unknown)
    install(pin, "TX", other, second_key, initial=(1 << 64) - 2)
    update(pin / "TX_BINDINGS", index, struct.pack("=Q", other), "exist")
    assert run(pin, "edge_seal", plain) == (0, reference(other, (1 << 64) - 1, second_key, plain))
    assert run(pin, "edge_seal", plain) == (2, plain)
    print("Packet lengths, independent encryption, tampering, edge isolation, replay window, concurrent duplicate and counter exhaustion passed.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("loader", type=Path)
    parser.add_argument("object", type=Path)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(dir="/sys/fs/bpf") as directory:
        pin = Path(directory)
        subprocess.run([args.loader.resolve(), args.object.resolve(), pin], check=True)
        check(pin)
