#!/usr/bin/env python3
"""Build the final IPA by injecting CardAuth.dylib into base/base.ipa."""

from __future__ import annotations

import argparse
import os
import plistlib
import shutil
import subprocess
import tempfile
import zipfile
from pathlib import Path

from inject_dylib import inject_load_dylib


DEFAULT_DYLIB_PATH = "@executable_path/CardAuth.dylib"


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


def find_app(stage: Path) -> tuple[Path, str]:
    payload = stage / "Payload"
    apps = sorted(payload.glob("*.app"))
    if len(apps) != 1:
        raise ValueError(f"expected one .app bundle in Payload, found {len(apps)}")
    info_path = apps[0] / "Info.plist"
    if not info_path.is_file():
        raise ValueError(f"missing {info_path}")
    info = plistlib.loads(info_path.read_bytes())
    executable_name = info.get("CFBundleExecutable")
    if not executable_name:
        raise ValueError("Info.plist has no CFBundleExecutable")
    return apps[0], executable_name


def sign_with_ldid(
    ldid: str,
    files: list[Path],
    mode: str,
    executable: Path,
    entitlements: Path | None,
    sign_identifier: str,
) -> None:
    for file_path in files:
        if mode == "ldid":
            command = [ldid, "-Cadhoc"]
            if file_path == executable and sign_identifier:
                command.append(f"-I{sign_identifier}")
            if file_path == executable and entitlements is not None:
                command.append(f"-S{entitlements}")
            else:
                command.append("-S")
            command.append(str(file_path))
        elif mode == "rcodesign":
            command = [ldid, "sign", "--ad-hoc", str(file_path)]
        else:
            raise ValueError(f"unsupported sign mode: {mode}")
        subprocess.run(command, check=True)


def zip_stage(stage: Path, output: Path) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as archive:
        for root, dirs, files in os.walk(stage):
            dirs.sort()
            files.sort()
            for name in files:
                path = Path(root) / name
                arcname = path.relative_to(stage).as_posix()
                archive.write(path, arcname)
    with zipfile.ZipFile(output) as archive:
        bad = archive.testzip()
        if bad:
            raise ValueError(f"corrupt zip member after packaging: {bad}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base", type=Path, default=Path("base/base.ipa"))
    parser.add_argument("--dylib", type=Path, default=Path("build/CardAuth.dylib"))
    parser.add_argument("--dylib-name", default="CardAuth.dylib")
    parser.add_argument("--dylib-subdir", default="")
    parser.add_argument("--install-name", default=DEFAULT_DYLIB_PATH)
    parser.add_argument("--output", type=Path, default=Path("dist/CardAuth.ipa"))
    parser.add_argument("--sign-command", default="", help="path to ldid or rcodesign")
    parser.add_argument("--sign-mode", choices=("ldid", "rcodesign"), default="ldid")
    parser.add_argument("--entitlements", type=Path, help="entitlements plist applied to the app executable")
    parser.add_argument("--sign-identifier", default="", help="CodeDirectory identifier for the app executable")
    parser.add_argument("--allow-unsigned", action="store_true")
    args = parser.parse_args()

    if not args.base.is_file():
        raise SystemExit(f"base IPA not found: {args.base}")
    if not args.dylib.is_file():
        raise SystemExit(f"compiled dylib not found: {args.dylib}")
    if not args.sign_command and not args.allow_unsigned:
        raise SystemExit("--sign-command ldid is required unless --allow-unsigned is explicitly set")
    if args.entitlements is not None and not args.entitlements.is_file():
        raise SystemExit(f"entitlements file not found: {args.entitlements}")

    args.output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".cardauth-", dir=args.output.parent) as tmp:
        stage = Path(tmp)
        with zipfile.ZipFile(args.base) as archive:
            safe_extract(archive, stage)
        app, executable_name = find_app(stage)
        executable = app / executable_name
        dylib_dir = app / args.dylib_subdir if args.dylib_subdir else app
        dylib_dir.mkdir(parents=True, exist_ok=True)
        target_dylib = dylib_dir / args.dylib_name
        shutil.copyfile(args.dylib, target_dylib)
        try:
            os.chmod(target_dylib, 0o755)
        except OSError:
            pass
        try:
            os.chmod(executable, 0o755)
        except OSError:
            pass

        data = bytearray(executable.read_bytes())
        patched, changed = inject_load_dylib(data, args.install_name)
        executable.write_bytes(patched)

        signature_dir = app / "_CodeSignature"
        if signature_dir.exists():
            shutil.rmtree(signature_dir)

        if args.sign_command:
            sign_with_ldid(
                args.sign_command,
                [target_dylib, executable],
                args.sign_mode,
                executable,
                args.entitlements,
                args.sign_identifier,
            )

        zip_stage(stage, args.output)

    state = "signed ad-hoc" if args.sign_command else "unsigned"
    print(f"Built {args.output} ({state}); dylib {'injected' if changed else 'already present'}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, zipfile.BadZipFile, subprocess.CalledProcessError) as exc:
        raise SystemExit(f"error: {exc}")

