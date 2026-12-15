#!/usr/bin/env python3
"""Verify that the built IPA contains an injected and loadable CardAuth.dylib."""

from __future__ import annotations

import argparse
import plistlib
import struct
import sys
import zipfile
from pathlib import PurePosixPath

from inject_dylib import inspect_macho


DEFAULT_DYLIB_PATH = "@executable_path/CardAuth.dylib"


def read_macho(data: bytes) -> dict:
    return inspect_macho(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("ipa")
    parser.add_argument("--dylib-name", default="CardAuth.dylib")
    parser.add_argument("--dylib-subdir", default="")
    parser.add_argument("--install-name", default=DEFAULT_DYLIB_PATH)
    parser.add_argument("--marker", action="append", default=[])
    args = parser.parse_args()

    with zipfile.ZipFile(args.ipa) as archive:
        names = set(archive.namelist())
        plist_names = [
            name for name in names
            if name.startswith("Payload/")
            and name.endswith(".app/Info.plist")
            and len(PurePosixPath(name).parts) == 3
        ]
        if len(plist_names) != 1:
            raise SystemExit(f"expected exactly one top-level app Info.plist, got {plist_names}")
        app_prefix = str(PurePosixPath(plist_names[0]).parent) + "/"
        info = plistlib.loads(archive.read(plist_names[0]))
        executable_name = info.get("CFBundleExecutable")
        if not executable_name:
            raise SystemExit("Info.plist has no CFBundleExecutable")
        executable_path = app_prefix + executable_name
        dylib_relative = (
            f"{args.dylib_subdir.strip('/')}/{args.dylib_name}"
            if args.dylib_subdir.strip("/")
            else args.dylib_name
        )
        dylib_zip_path = app_prefix + dylib_relative
        if executable_path not in names:
            raise SystemExit(f"missing executable: {executable_path}")
        if dylib_zip_path not in names:
            raise SystemExit(f"missing dylib: {dylib_zip_path}")

        executable = archive.read(executable_path)
        dylib = archive.read(dylib_zip_path)
        exe_info = read_macho(executable)
        dylib_info = read_macho(dylib)

        dylib_names = [name for _, name in exe_info["dylibs"]]
        if args.install_name not in dylib_names:
            raise SystemExit(f"{args.install_name} is not loaded by the app executable")
        if dylib_info["filetype"] != 6:
            raise SystemExit("CardAuth.dylib is not a Mach-O dylib")
        if dylib_info["cputype"] != 0x0100000C:
            raise SystemExit(f"unexpected dylib CPU type: 0x{dylib_info['cputype']:x}")
        markers = args.marker or ["WY1.", "CardAuth.dylib", "SecKeyVerifySignature"]
        for marker in markers:
            marker_bytes = marker.encode("utf-8") if isinstance(marker, str) else marker
            if marker_bytes not in dylib:
                raise SystemExit(f"compiled dylib is missing expected marker: {marker!r}")

    print("IPA verification passed:")
    print(f"  app={app_prefix}")
    print(f"  executable={executable_path}")
    print(f"  dylib={dylib_zip_path} ({len(dylib)} bytes)")
    print(f"  load_command={args.install_name}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile) as exc:
        print(f"error: {exc}", file=sys.stderr)
        raise SystemExit(2)

