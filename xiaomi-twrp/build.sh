#!/bin/sh
# usage: ./build.sh path/to/xiaomi-kdrv   ->  xiaomi-kdrv-twrp.zip
set -e
BIN="$1"
[ -f "$BIN" ] || { echo "usage: $0 path/to/xiaomi-kdrv (aarch64 binary)"; exit 1; }
file "$BIN" | grep -q aarch64 || { echo "warning: $BIN does not look like an aarch64 binary"; }
mkdir -p stage/vendor/bin
cp "$BIN" stage/vendor/bin/xiaomi-kdrv
chmod 755 stage/vendor/bin/xiaomi-kdrv
rm -f xiaomi-kdrv-twrp.zip
( cd stage && zip -q -r -X ../xiaomi-kdrv-twrp.zip META-INF vendor )
unzip -l xiaomi-kdrv-twrp.zip
