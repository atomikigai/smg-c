#!/usr/bin/env python3
"""Build small FreeArc archives with identical payloads and different codecs and CRCs."""
import lzma
from pathlib import Path
import struct
import zlib

SIGNATURE = b"ArC\x01"
METHOD = b"lzma:mfbt4:d1m"
FILES = [(b"payload.txt", b"Archivo de prueba FreeArc.\n"),
         (b"other.txt", b"Segundo archivo del mismo bloque.\n")]


def integer(value):
    for count in range(1, 9):
        if value < (1 << (7 * count)):
            raw = (value << count) | ((1 << (count - 1)) - 1)
            return raw.to_bytes(count, "little")
    return b"\xff" + value.to_bytes(8, "little")


def word(value):
    return struct.pack("<I", value)


def encode(method, data):
    if method == b"storing":
        return data
    return lzma.compress(data, format=lzma.FORMAT_RAW,
                         filters=[{"id": lzma.FILTER_LZMA1, "dict_size": 1 << 20}])


def fitgirl_crc(data):
    value = 0xFFFFFFFF
    for byte in data:
        value ^= byte
        for _ in range(8):
            value = (value >> 1) ^ (0x0895171B if value & 1 else 0)
    return value ^ 0xFFFFFFFF


def descriptor(kind, method, plain, packed, crc):
    return (integer(kind) + method + b"\0" + integer(len(plain)) +
            integer(len(packed)) + word(crc(plain)))


def control(kind, method, plain, crc):
    packed = encode(method, plain)
    local = SIGNATURE + descriptor(kind, method, plain, packed, crc)
    return packed + local + word(crc(local))


def create(method, crc, blocks=(FILES,)):
    header = SIGNATURE + integer(0)
    arc = bytearray(control(1, b"storing", header, crc))
    files = [entry for entries in blocks for entry in entries]
    spans = []
    for entries in blocks:
        packed = encode(method, b"".join(data for _, data in entries))
        spans.append((len(arc), len(packed)))
        arc.extend(packed)
    directory_at = len(arc)
    directory = (integer(len(blocks)) +
                 b"".join(integer(len(entries)) for entries in blocks) +
                 (method + b"\0") * len(blocks) +
                 b"".join(integer(directory_at - offset) for offset, _ in spans) +
                 b"".join(integer(size) for _, size in spans) +
                 integer(1) + b"data\0" +
                 b"".join(name + b"\0" for name, _ in files) +
                 b"".join(integer(0) for _ in files) +
                 b"".join(integer(len(data)) for _, data in files) +
                 b"\0" * (5 * len(files)) +
                 b"".join(word(crc(data)) for _, data in files))
    arc += control(3, METHOD, directory, crc)
    footer_at = len(arc)
    footer = integer(2)
    for kind, codec, offset, plain in [(1, b"storing", 0, header),
                                       (3, METHOD, directory_at, directory)]:
        packed = encode(codec, plain)
        record = descriptor(kind, codec, plain, packed, crc)
        prefix_length = len(integer(kind)) + len(codec) + 1
        footer += record[:prefix_length] + integer(footer_at - offset) + record[prefix_length:]
    footer += b"\0\0\0"
    return bytes(arc) + control(4, METHOD, footer, crc)


if __name__ == "__main__":
    root = Path(__file__).resolve().parent
    for name, method, crc in [("stored", b"storing", zlib.crc32),
                              ("lzma", METHOD, zlib.crc32),
                              ("fitgirl-stored", b"storing", fitgirl_crc)]:
        (root / f"{name}.arc").write_bytes(create(method, crc))
