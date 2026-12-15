#!/usr/bin/env bash
# Build and flash an EgeKey through tools/serial_bridge.py, with no button presses.
# The running firmware's BOOTLOADER command drops the chip into the ROM downloader,
# esptool writes the images over the raw socket, and a watchdog reset starts the app.
#
# Usage: EXPECT_MAC=<mac> ./flash-remote.sh <pio env> <bridge host:port>
#   e.g. EXPECT_MAC=b8:1f:3f:a4:56:1c ./flash-remote.sh eserlink 192.168.2.106:4820
# With EXPECT_MAC set, nothing is written unless the chip's MAC matches.
set -euo pipefail
cd "$(dirname "$0")"
ENV="${1:?pio env (egekey or eserlink)}"
BRIDGE="${2:?bridge host:port}"
PIO="${PIO:-pio}"
command -v "$PIO" >/dev/null || PIO=/root/.pio-venv/bin/pio

"$PIO" run -e "$ENV"
B=".pio/build/$ENV"
FLASH_SIZE=$(sed -n "/^\[env:$ENV\]/,/^\[/s/^board_upload.flash_size *= *//p" platformio.ini)
BOOT_APP0=$(find ~/.platformio/packages/framework-arduinoespressif32/tools/partitions -name boot_app0.bin | head -1)

echo "requesting download mode via $BRIDGE"
python3 - "$BRIDGE" <<'EOF' || echo "no answer (already in download mode?)"
import socket, sys, time
host, port = sys.argv[1].rsplit(":", 1)
s = socket.create_connection((host, int(port)), 5)
s.settimeout(2)
s.sendall(b"\nBOOTLOADER\n")
time.sleep(1.5)
out = b""
try:
    while True:
        d = s.recv(512)
        if not d:
            break
        out += d
except socket.timeout:
    pass
s.close()
print(out.decode(errors="replace").strip())
sys.exit(0 if b"waiting for download" in out else 1)
EOF
sleep 2

if [ -n "${EXPECT_MAC:-}" ]; then
    MAC=$("$PIO" pkg exec -p tool-esptool -- esptool --chip esp32s3 -p "socket://$BRIDGE" \
        --before no-reset --after no-reset read-mac 2>&1 | sed -n 's/^MAC: *//p' | head -1)
    if [ "${MAC,,}" != "${EXPECT_MAC,,}" ]; then
        echo "MAC mismatch: board is '$MAC', expected '$EXPECT_MAC'; nothing written"
        exit 1
    fi
    echo "board MAC $MAC confirmed"
    sleep 1
fi

# The watchdog reset drops the socket, so esptool's final read error is expected.
LOG=$(mktemp)
trap 'rm -f "$LOG"' EXIT
"$PIO" pkg exec -p tool-esptool -- esptool --chip esp32s3 -p "socket://$BRIDGE" \
    --before no-reset --after watchdog-reset write-flash \
    --flash-mode dio --flash-freq 80m --flash-size "$FLASH_SIZE" \
    0x0 "$B/bootloader.bin" 0x8000 "$B/partitions.bin" 0xe000 "$BOOT_APP0" 0x10000 "$B/firmware.bin" \
    >"$LOG" 2>&1 || true
grep -v "VID/PID\|Writing at" "$LOG"
if [ "$(grep -c "Hash of data verified" "$LOG")" -eq 4 ]; then
    echo "flashed $ENV"
else
    echo "flash failed"
    exit 1
fi
