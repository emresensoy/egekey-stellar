// EgeKey over WebSerial (Chrome, Edge): the same line protocol the CLI uses.
import { DeviceSigner, LineSplitter } from '../src/core/signers.js';

export const webSerialSupported = () => 'serial' in navigator;

export async function openWebSerial() {
  // ESP32-S3 USB Serial/JTAG (the EgeKey's native USB port).
  const port = await navigator.serial.requestPort({ filters: [{ usbVendorId: 0x303a }] });
  await port.open({ baudRate: 115200 });
  await port.setSignals({ dataTerminalReady: true, requestToSend: false }).catch(() => {});

  const lines = new LineSplitter();
  const decoder = new TextDecoderStream();
  const piped = port.readable.pipeTo(decoder.writable).catch(() => {});
  const reader = decoder.readable.getReader();
  (async () => {
    try {
      for (;;) {
        const { value, done } = await reader.read();
        if (done) break;
        lines.push(value);
      }
    } catch {
      // port closed or unplugged
    }
  })();
  const writer = port.writable.getWriter();
  const encoder = new TextEncoder();

  return new DeviceSigner({
    write: (text) => writer.write(encoder.encode(text)),
    onLine: (fn) => lines.onLine(fn),
    close: async () => {
      await reader.cancel().catch(() => {});
      await piped;
      writer.releaseLock();
      await port.close().catch(() => {});
    },
  });
}
