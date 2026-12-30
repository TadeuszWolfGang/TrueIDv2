"""Read the agent's PE32+ metadata without executing it or loading host DLLs.

This reader accepts one version resource, one string table, no certificate
table and no delayed imports. Windows still has to measure Authenticode.
"""

import re
import struct

EXE = "net-identity-agent.exe"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def expected_strings(version):
    require(
        re.fullmatch(r"(?:0|[1-9]\d{0,4})(?:\.(?:0|[1-9]\d{0,4})){2}", version, re.ASCII),
        "expected stable X.Y.Z version",
    )
    require(max(map(int, version.split("."))) <= 65535, "Windows version field overflow")
    return {
        "ProductName": "TrueID",
        "FileDescription": "TrueID Identity Agent",
        "InternalName": "net-identity-agent",
        "OriginalFilename": EXE,
        "CompanyName": "TadeuszWolfGang",
        "LegalCopyright": "Copyright (c) 2025-2026 TadeuszWolfGang",
        "FileVersion": version + ".0",
        "ProductVersion": version + ".0",
    }


def _version(blob, version):
    """Check both VS_FIXEDFILEINFO and UTF-16 strings, including duplicate keys."""

    def block(pos, end):
        require(pos + 6 <= end, "short resource block")
        size, count, text = struct.unpack_from("<HHH", blob, pos)
        end2 = pos + size
        require(8 <= size and end2 <= end and text in (0, 1), "bad resource length/type")
        pos += 6
        key = pos
        while pos + 2 <= end2 and blob[pos : pos + 2] != b"\0\0":
            pos += 2
        require(pos + 2 <= end2, "unterminated resource key")
        name = blob[key:pos].decode("utf-16-le")
        start = (pos + 5) & ~3
        stop = start + count * (1 + text)
        require(stop <= end2, "truncated resource value")
        return name, blob[start:stop], stop, end2

    def children(pos, end):
        seen = set()
        while (pos + 3) & ~3 < end:
            key, value, start, pos = block((pos + 3) & ~3, end)
            require(key not in seen, "duplicate resource key")
            seen.add(key)
            yield key, value, start, pos

    name, raw, start, end = block(0, len(blob))
    require(name == "VS_VERSION_INFO" and len(raw) == 52, "invalid version resource")
    signature, _, *fixed = struct.unpack("<13I", raw)
    x, y, z = map(int, version.split("."))
    require(
        signature == 0xFEEF04BD and fixed[:4] == [(x << 16) | y, z << 16] * 2,
        "file or product numeric version mismatch",
    )
    tables = []
    for key, _, pos, limit in children(start, end):
        if key == "StringFileInfo":
            tables = list(children(pos, limit))
    require(len(tables) == 1, "expected exactly one StringFileInfo table")
    _, _, pos, end = tables[0]
    strings = {}
    for key, value, _, _ in children(pos, end):
        require(value.endswith(b"\0\0"), "unterminated metadata")
        strings[key] = value[:-2].decode("utf-16-le")
    require(strings == expected_strings(version), "unexpected PE strings or product version")
    return strings


def inspect(data, version):
    """Return bounded, printable agent metadata after file-format checks."""
    expected_strings(version)

    def read(offset, fmt):
        width = struct.calcsize("<" + fmt)
        require(0 <= offset <= len(data) - width, "truncated PE")
        return struct.unpack_from("<" + fmt, data, offset)

    require(data[:2] == b"MZ", "expected Windows executable")
    (pe,) = read(60, "I")
    sig, machine, number, _, _, _, size, flags = read(pe, "4sHHIIIHH")
    require(sig == b"PE\0\0" and machine == 0x8664 and flags & 2 and not flags & 0x2000, "expected x64 EXE")
    header = pe + 24
    require(1 <= number <= 96 and size >= 240 and read(header, "H") == (0x20B,), "expected PE32+")
    require(read(header + 108, "I") == (16,), "unexpected directory count")
    sections = [read(header + size + 40 * i + 8, "IIII") for i in range(number)]

    def offset(rva, length):
        matches = [
            raw + rva - base
            for _, base, width, raw in sections
            if base <= rva and rva + length <= base + width and raw + width <= len(data)
        ]
        require(len(matches) == 1, "invalid or overlapping PE section")
        return matches[0]

    def directory(index):
        return read(header + 112 + index * 8, "II")

    require(directory(4) == (0, 0), "unexpected certificate directory in unsigned agent")
    require(directory(13) == (0, 0), "delay-loaded imports require review")
    rva, length = directory(1)
    require(40 <= length <= 2**20, "bad import table")
    base = offset(rva, length)
    dlls = set()
    for pos in range(base, base + length - 19, 20):
        row = read(pos, "5I")
        if not any(row):
            break
        ptr = offset(row[3], 1)
        end = data.find(b"\0", ptr, ptr + 256)
        require(end > ptr, "unterminated import name")
        dll = data[ptr:end].decode("ascii").lower()
        require(re.fullmatch(r"[a-z0-9._-]+\.dll", dll), "invalid DLL name")
        dlls.add(dll)
    else:
        raise ValueError("unterminated import table")
    require(dlls, "no imports")

    rva, length = directory(2)
    require(16 <= length <= 2**20, "bad resource table")
    base = offset(rva, length)
    node = 0
    for level in range(3):
        require(node + 16 <= length, "resource pointer outside directory")
        count = sum(read(base + node + 12, "HH"))
        require(node + 16 + 8 * count <= length, "truncated directory")
        rows = [read(base + node + 16 + 8 * i, "II") for i in range(count)]
        matches = [ptr for key, ptr in rows if level or key == 16]
        require(len(matches) == 1, "missing or ambiguous VERSIONINFO")
        ptr = matches[0]
        require(bool(ptr >> 31) == (level < 2), "invalid resource path")
        node = ptr & 0x7FFFFFFF
    require(node + 16 <= length, "invalid version data pointer")
    addr, width = read(base + node, "II")
    require(
        0 < width <= 65535 and rva <= addr and addr + width <= rva + length,
        "version outside resource directory",
    )
    pos = offset(addr, width)
    return {
        "architecture": "x86_64",
        "certificate_table": "absent",
        "dlls": sorted(dlls),
        "strings": _version(data[pos : pos + width], version),
    }
