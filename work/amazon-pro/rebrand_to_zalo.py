#!/usr/bin/env python3
"""Rebrand the extracted Zalo-based TIPA to the visible brand name Zalo."""

from __future__ import annotations

import argparse
import os
import plistlib
import shutil
import struct
import subprocess
import tempfile
import zipfile
from pathlib import Path


OLD_BRAND = "小糊涂Bin565656"
NEW_BRAND = "Zalo"
CFSTRING_OFFSET = 0x8100
CFSTRING_DATA_OFFSET = 0x6094
CFSTRING_DATA_SIZE = 26
AT_CFSTRING_OFFSET = 0x8160
AT_CFSTRING_DATA_OFFSET = 0x60AE
AT_CFSTRING_DATA_SIZE = 28


def safe_extract(archive: zipfile.ZipFile, destination: Path) -> None:
    root = destination.resolve()
    for member in archive.infolist():
        target = (destination / member.filename).resolve()
        if target != root and root not in target.parents:
            raise ValueError(f"unsafe zip member: {member.filename}")
        if member.is_dir():
            target.mkdir(parents=True, exist_ok=True)
            continue
        target.parent.mkdir(parents=True, exist_ok=True)
        with archive.open(member, "r") as source, target.open("wb") as output:
            shutil.copyfileobj(source, output)
        mode = member.external_attr >> 16
        if mode:
            try:
                os.chmod(target, mode & 0o777)
            except OSError:
                pass


def patch_gate(path: Path) -> None:
    data = bytearray(path.read_bytes())

    patches = [
        (CFSTRING_OFFSET, CFSTRING_DATA_OFFSET, CFSTRING_DATA_SIZE, OLD_BRAND, NEW_BRAND),
        (AT_CFSTRING_OFFSET, AT_CFSTRING_DATA_OFFSET, AT_CFSTRING_DATA_SIZE,
         "@" + OLD_BRAND, "@" + NEW_BRAND),
    ]
    for cf_offset, data_offset, data_size, old_value, new_value in patches:
        region = bytes(data[data_offset:data_offset + data_size])
        old_payload = old_value.encode("utf-16le") + b"\0\0"
        if region[:len(old_payload)] != old_payload:
            raise ValueError("unexpected current brand payload in ZaloT3Gate.dylib")
        new_payload = new_value.encode("utf-16le") + b"\0\0"
        data[data_offset:data_offset + data_size] = (
            new_payload + b"\0" * (data_size - len(new_payload))
        )

        flags, data_pointer, length = struct.unpack_from("<I4xQQ", data, cf_offset + 8)
        if flags != 0x7D0 or data_pointer != data_offset or length != len(old_value):
            raise ValueError(
                f"unexpected CFString layout at 0x{cf_offset:x}: flags=0x{flags:x}, "
                f"data=0x{data_pointer:x}, length={length}"
            )
        struct.pack_into("<Q", data, cf_offset + 24, len(new_value))
    path.write_bytes(data)


def patch_info_plist(path: Path) -> None:
    info = plistlib.loads(path.read_bytes())
    if info.get("CFBundleDisplayName") != OLD_BRAND or info.get("CFBundleName") != OLD_BRAND:
        raise ValueError("unexpected current bundle display/name")
    info["CFBundleDisplayName"] = NEW_BRAND
    info["CFBundleName"] = NEW_BRAND
    info["NSFaceIDUsageDescription"] = "使用面容 ID 验证身份并登录应用"
    path.write_bytes(plistlib.dumps(info, fmt=plistlib.FMT_BINARY, sort_keys=False))


def zip_stage(stage: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for root, dirs, files in os.walk(stage):
            dirs.sort()
            files.sort()
            for name in files:
                path = Path(root) / name
                archive.write(path, path.relative_to(stage).as_posix())
    with zipfile.ZipFile(output) as archive:
        bad = archive.testzip()
        if bad:
            raise ValueError(f"corrupt output zip member: {bad}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=Path("work/amazon-pro/base.tipa"))
    parser.add_argument("--output", type=Path, default=Path("dist/亚马逊Pro版本_Zalo品牌.tipa"))
    parser.add_argument("--ldid", type=Path, default=Path("analysis/ldid.exe"))
    args = parser.parse_args()

    if not args.base.is_file():
        raise SystemExit(f"base archive not found: {args.base}")
    if not args.ldid.is_file():
        raise SystemExit(f"ldid not found: {args.ldid}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".zalo-brand-", dir=args.output.parent) as tmp:
        stage = Path(tmp)
        with zipfile.ZipFile(args.base) as archive:
            safe_extract(archive, stage)
        app = stage / "Payload" / "Zalo.app"
        gate = app / "Frameworks" / "ZaloT3Gate.dylib"
        info = app / "Info.plist"
        if not gate.is_file() or not info.is_file():
            raise ValueError("expected Zalo.app resources are missing")

        patch_gate(gate)
        patch_info_plist(info)
        subprocess.run(
            [
                str(args.ldid.resolve()),
                "-Cadhoc",
                "-IZaloT3Gate.dylib",
                "-S",
                str(gate.resolve()),
            ],
            check=True,
        )
        try:
            os.chmod(gate, 0o755)
        except OSError:
            pass
        zip_stage(stage, args.output)

    print(f"Built {args.output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"error: {exc}")

