#!/usr/bin/env python3
"""Append an LC_LOAD_DYLIB command to a thin 64-bit Mach-O executable."""

from __future__ import annotations

import argparse
import struct
from pathlib import Path


MH_MAGIC_64 = 0xFEEDFACF
LC_LOAD_DYLIB = 0x0C
LC_ID_DYLIB = 0x0D
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_REEXPORT_DYLIB = 0x8000001F
LC_SEGMENT_64 = 0x19
DYLIB_COMMANDS = {LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB, LC_REEXPORT_DYLIB, LC_ID_DYLIB}


def align8(value: int) -> int:
    return (value + 7) & ~7


def cstring(data: bytes, start: int, limit: int) -> str:
    end = data.find(b"\0", start, start + limit)
    if end < 0:
        end = start + limit
    return data[start:end].decode("utf-8", "replace")


def inspect_macho(data: bytes) -> dict:
    if len(data) < 32 or struct.unpack_from("<I", data, 0)[0] != MH_MAGIC_64:
        raise ValueError("expected a thin little-endian 64-bit Mach-O")
    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = (
        struct.unpack_from("<IiiIIIII", data, 0)
    )
    dylibs: list[tuple[int, str]] = []
    first_section_offset: int | None = None
    cursor = 32
    for _ in range(ncmds):
        if cursor + 8 > len(data):
            raise ValueError("truncated load-command table")
        cmd, cmdsize = struct.unpack_from("<II", data, cursor)
        if cmdsize < 8 or cursor + cmdsize > 32 + sizeofcmds:
            raise ValueError("invalid load-command size")
        if cmd in DYLIB_COMMANDS:
            name_offset = struct.unpack_from("<I", data, cursor + 8)[0]
            dylibs.append((cmd, cstring(data, cursor + name_offset, cmdsize - name_offset)))
        elif cmd == LC_SEGMENT_64 and cmdsize >= 72:
            nsects = struct.unpack_from("<I", data, cursor + 64)[0]
            sect = cursor + 72
            for _ in range(nsects):
                if sect + 80 > cursor + cmdsize:
                    raise ValueError("truncated section table")
                section_offset = struct.unpack_from("<I", data, sect + 48)[0]
                if section_offset:
                    if first_section_offset is None or section_offset < first_section_offset:
                        first_section_offset = section_offset
                sect += 80
        cursor += cmdsize
    if cursor != 32 + sizeofcmds:
        raise ValueError("ncmds/sizeofcmds mismatch")
    return {
        "cputype": cputype,
        "cpusubtype": cpusubtype,
        "filetype": filetype,
        "ncmds": ncmds,
        "sizeofcmds": sizeofcmds,
        "first_section_offset": first_section_offset,
        "dylibs": dylibs,
    }


def make_load_dylib_command(path: str) -> bytes:
    encoded = path.encode("utf-8") + b"\0"
    cmdsize = align8(24 + len(encoded))
    command = struct.pack(
        "<IIIIII",
        LC_LOAD_DYLIB,
        cmdsize,
        24,  # name offset
        2,  # timestamp
        0x00010000,  # current version 1.0
        0x00010000,  # compatibility version 1.0
    )
    return command + encoded + b"\0" * (cmdsize - len(command) - len(encoded))


def inject_load_dylib(data: bytearray, dylib_path: str) -> tuple[bytearray, bool]:
    info = inspect_macho(bytes(data))
    if info["filetype"] != 2:
        raise ValueError("target must be a Mach-O executable (MH_EXECUTE)")
    if any(name == dylib_path for _, name in info["dylibs"]):
        return data, False

    command = make_load_dylib_command(dylib_path)
    table_end = 32 + info["sizeofcmds"]
    new_end = table_end + len(command)
    limit = info["first_section_offset"] or len(data)
    if new_end > limit:
        raise ValueError("not enough padding in Mach-O header for another load command")
    if any(data[table_end:new_end]):
        raise ValueError("Mach-O header padding is non-zero; refusing to overwrite it")

    data[table_end:new_end] = command
    ncmds = info["ncmds"] + 1
    sizeofcmds = info["sizeofcmds"] + len(command)
    struct.pack_into("<II", data, 16, ncmds, sizeofcmds)
    return data, True


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("binary", type=Path)
    parser.add_argument("dylib_path", nargs="?", default="@executable_path/CardAuth.dylib")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    data = bytearray(args.binary.read_bytes())
    patched, changed = inject_load_dylib(data, args.dylib_path)
    output = args.output or args.binary
    if changed:
        output.write_bytes(patched)
    elif output != args.binary:
        output.write_bytes(data)
    print(f"{'injected' if changed else 'already present'}: {args.dylib_path} -> {output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

