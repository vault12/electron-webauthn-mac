#!/bin/sh
# Builds the addon: compiles the Swift sources into native/webauthn_mac_addon.node.
#
#   sh build.sh            for the architecture of this Mac
#   ARCH=x86_64 sh build.sh
#
# Node-API's functions are left for the program that loads the addon to provide
# (Node or Electron), which is how every Node addon is linked.
set -eu
cd "$(dirname "$0")"
ARCH="${ARCH:-$(uname -m)}"
MACOS_MINIMUM=13.0
HEADERS=node_modules/node-api-headers/include
[ -f "$HEADERS/node_api.h" ] || { echo "Node-API headers are missing: run npm install." >&2; exit 1; }
rm -rf native
mkdir -p native
swiftc -emit-library -o native/webauthn_mac_addon.node \
  -module-name webauthn_mac_addon -swift-version 5 -O \
  -target "$ARCH-apple-macos$MACOS_MINIMUM" \
  -I src/CNodeAPI -Xcc -I"$HEADERS" \
  -Xlinker -undefined -Xlinker dynamic_lookup \
  src/NodeAddon.swift src/WebAuthnMac.swift src/PasskeyManager.swift
echo "native/webauthn_mac_addon.node ($ARCH, macOS $MACOS_MINIMUM+)"
