#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"
mkdir -p build dist

run_apt() {
    if [ "$(id -u)" -eq 0 ]; then
        apt-get "$@"
    else
        sudo apt-get "$@"
    fi
}

if ! command -v clang >/dev/null 2>&1 || ! command -v lld >/dev/null 2>&1; then
    run_apt update -qq
    run_apt install -y -qq clang lld xz-utils curl ca-certificates python3 file
    run_apt install -y -qq ldid >/dev/null 2>&1 || true
fi

SDK_ROOT="/tmp/iPhoneOS16.5.sdk"
if [ ! -d "$SDK_ROOT" ]; then
    SDK_ARCHIVE="/tmp/iPhoneOS16.5.sdk.tar.xz"
    rm -f "$SDK_ARCHIVE"
    for base in \
        "https://ghfast.top/https://github.com" \
        "https://gh-proxy.com/https://github.com" \
        "https://github.com"; do
        url="$base/theos/sdks/releases/download/master-146e41f/iPhoneOS16.5.sdk.tar.xz"
        if curl -L --fail --retry 3 --connect-timeout 20 -o "$SDK_ARCHIVE" "$url"; then
            break
        fi
    done
    test -s "$SDK_ARCHIVE"
    tar -xf "$SDK_ARCHIVE" -C /tmp
fi
test -d "$SDK_ROOT/System/Library/Frameworks/UIKit.framework"

if command -v ldid >/dev/null 2>&1; then
    LDID="$(command -v ldid)"
else
    LDID="/tmp/ldid"
    if [ ! -x "$LDID" ]; then
        for base in \
            "https://ghfast.top/https://github.com" \
            "https://gh-proxy.com/https://github.com" \
            "https://github.com"; do
            url="$base/ProcursusTeam/ldid/releases/download/v2.1.5-procursus8/ldid_linux_x86_64"
            if curl -L --fail --retry 3 --connect-timeout 20 -o "$LDID" "$url"; then
                break
            fi
        done
        echo "d7d8c8b06ec913b2778e3e2e0306b5383e83fafe994a3f8acf25f4a525e2a9e9  $LDID" | sha256sum -c -
        chmod +x "$LDID"
    fi
fi

CLANG="$(command -v clang)"
"$CLANG" \
    -target arm64-apple-ios14.0 \
    -isysroot "$SDK_ROOT" \
    -fobjc-arc \
    -O2 \
    -dynamiclib \
    -fuse-ld=lld \
    -Wl,-undefined,dynamic_lookup \
    -Wl,-platform_version,ios,14.0,16.5 \
    -install_name @executable_path/Frameworks/SceneFix.dylib \
    -framework UIKit \
    -framework Foundation \
    work/amazon-pro/SceneFix.m \
    -o build/SceneFix.dylib
file build/SceneFix.dylib

python3 work/amazon-pro/rebrand_to_zalo.py \
    --base work/amazon-pro/base.tipa \
    --output build/amazon-zalo-brand.tipa \
    --ldid "$LDID"

"$CLANG" \
    -target arm64-apple-ios14.0 \
    -isysroot "$SDK_ROOT" \
    -fobjc-arc \
    -fblocks \
    -O2 \
    -dynamiclib \
    -fuse-ld=lld \
    -Wl,-undefined,dynamic_lookup \
    -Wl,-platform_version,ios,14.0,16.5 \
    -I work/amazon-pro/cardgate-src \
    -I work/amazon-pro/cardgate-src/crypto \
    -install_name @executable_path/Frameworks/CardGate.dylib \
    -framework UIKit \
    -framework Foundation \
    -framework CoreGraphics \
    -framework QuartzCore \
    -framework LocalAuthentication \
    work/amazon-pro/cardgate-src/CardGate.m \
    work/amazon-pro/cardgate-src/crypto/wy2.c \
    work/amazon-pro/cardgate-src/crypto/tweetnacl.c \
    work/amazon-pro/cardgate-src/crypto/wyguard.c \
    -o build/CardGate.dylib
file build/CardGate.dylib

python3 tools/build_ipa.py \
    --base build/amazon-zalo-brand.tipa \
    --dylib build/CardGate.dylib \
    --dylib-name CardGate.dylib \
    --dylib-subdir Frameworks \
    --install-name @executable_path/Frameworks/CardGate.dylib \
    --output build/amazon-zalo-cardgate.tipa \
    --sign-command "$LDID" \
    --sign-mode ldid \
    --entitlements work/amazon-pro/Zalo.entitlements.plist \
    --sign-identifier com.vng.zalo

python3 tools/build_ipa.py \
    --base build/amazon-zalo-cardgate.tipa \
    --dylib build/SceneFix.dylib \
    --dylib-name SceneFix.dylib \
    --dylib-subdir Frameworks \
    --install-name @executable_path/Frameworks/SceneFix.dylib \
    --output dist/AmazonPro-Zalo-CardGate-SceneFix.tipa \
    --sign-command "$LDID" \
    --sign-mode ldid \
    --entitlements work/amazon-pro/Zalo.entitlements.plist \
    --sign-identifier com.vng.zalo

python3 tools/verify_ipa.py dist/AmazonPro-Zalo-CardGate-SceneFix.tipa \
    --dylib-name CardGate.dylib \
    --dylib-subdir Frameworks \
    --install-name @executable_path/Frameworks/CardGate.dylib \
    --marker CGGateVC \
    --marker wyguard_check_fast \
    --marker wy2_card

python3 tools/verify_ipa.py dist/AmazonPro-Zalo-CardGate-SceneFix.tipa \
    --dylib-name SceneFix.dylib \
    --dylib-subdir Frameworks \
    --install-name @executable_path/Frameworks/SceneFix.dylib \
    --marker CGate \
    --marker windowScene \
    --marker _win

ls -lh dist/AmazonPro-Zalo-CardGate-SceneFix.tipa

