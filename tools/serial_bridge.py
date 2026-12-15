"""Raw TCP bridge for an EgeKey's USB serial port, for driving a board on another PC.

Run it on the PC the board is plugged into:

    python serial_bridge.py --port COM22 --listen 0.0.0.0:4820 --allow 172.16.2.33

Then, from the allowed machine:
    host CLI : node src/cli.js -d tcp://<pc-ip>:4820 device
    esptool  : esptool -p socket://<pc-ip>:4820 --before no-reset ...   (after BOOTLOADER)

- Only addresses given with --allow (and 127.0.0.1) may connect.
- One client at a time. The serial port is opened when a client connects and closed when
  it leaves, so the ESP32-S3's native USB re-enumerating after a reset does not break the
  bridge. DTR/RTS stay low so opening the port does not reset or strap the chip.
- Bytes pass through unchanged; the board still asks for a button press before it signs.
"""
import argparse
import socket
import threading
import time

import serial


def open_port(name, wait_s=10.0):
    """Open the port, waiting a little for it to reappear after a USB re-enumeration."""
    deadline = time.monotonic() + wait_s
    while True:
        try:
            ser = serial.serial_for_url(name, do_not_open=True, baudrate=115200, timeout=0.05)
            ser.dtr = False
            ser.rts = False
            ser.open()
            return ser
        except serial.SerialException:
            if time.monotonic() > deadline:
                raise
            time.sleep(0.2)


def serve(client, port_name):
    try:
        ser = open_port(port_name)
    except serial.SerialException as e:
        print(f"cannot open {port_name}: {e} (is another program using it?)")
        return
    alive = threading.Event()
    alive.set()

    def to_client():
        while alive.is_set():
            try:
                data = ser.read(ser.in_waiting or 1)
                if data:
                    client.sendall(data)
            except (OSError, serial.SerialException) as e:
                print(f"serial side closed: {e}")
                break
        alive.clear()
        try:
            client.shutdown(socket.SHUT_RDWR)  # wake the recv() below
        except OSError:
            pass

    t = threading.Thread(target=to_client, daemon=True)
    t.start()
    try:
        while alive.is_set():
            data = client.recv(4096)
            if not data:
                break
            ser.write(data)
    except (OSError, serial.SerialException) as e:
        print(f"connection closed: {e}")
    finally:
        alive.clear()
        t.join(1)
        try:
            ser.close()
        except (OSError, serial.SerialException):
            pass


def main():
    ap = argparse.ArgumentParser(description="Raw TCP bridge for an EgeKey serial port")
    ap.add_argument("--port", required=True, help="serial port of the board, e.g. COM22")
    ap.add_argument("--listen", default="127.0.0.1:4820", help="host:port to listen on")
    ap.add_argument("--allow", action="append", default=[], help="client IP allowed to connect (repeatable)")
    args = ap.parse_args()

    host, port = args.listen.rsplit(":", 1)
    allowed = set(args.allow) | {"127.0.0.1"}
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((host, int(port)))
    srv.listen(1)
    print(f"{args.port} on {host}:{port}, allowed: {', '.join(sorted(allowed))}. Ctrl+C to stop")
    while True:
        client, (ip, _) = srv.accept()
        if ip not in allowed:
            print(f"refused {ip} (not in --allow)")
            client.close()
            continue
        client.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        print(f"client {ip} connected")
        try:
            serve(client, args.port)
        except Exception as e:  # keep serving the next client whatever went wrong
            print(f"error: {e!r}")
        finally:
            client.close()
            print(f"client {ip} left")


if __name__ == "__main__":
    main()
