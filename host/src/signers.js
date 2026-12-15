// Node side of the signers: simulator keys in a local file, and the EgeKey
// over USB-CDC or a raw TCP serial bridge (tools/serial_bridge.py). The
// signing logic itself is in core/signers.js, shared with the web page.
import { once } from 'node:events';
import net from 'node:net';
import { SerialPort } from 'serialport';
import { DeviceSigner, LineSplitter, SimSigner as CoreSimSigner } from './core/signers.js';
import { readState, writeState } from './config.js';

export * from './core/signers.js';

const SIM_STATE = 'sim-device.json';

export class SimSigner extends CoreSimSigner {
  /** Load the simulator keys, creating them (on `curve`) on first use. */
  static load({ curve = 'secp256r1' } = {}) {
    let state = readState(SIM_STATE);
    if (!state) {
      state = CoreSimSigner.newState(curve);
      writeState(SIM_STATE, state);
    }
    return new SimSigner(state);
  }
}

/** Line transport over a Node stream (serial port or socket). */
function streamTransport(stream, close) {
  const lines = new LineSplitter();
  stream.setEncoding?.('utf8');
  stream.on('data', (chunk) => lines.push(typeof chunk === 'string' ? chunk : chunk.toString('utf8')));
  return { write: (text) => stream.write(text), onLine: (fn) => lines.onLine(fn), close };
}

export async function openSerial(path) {
  const port = new SerialPort({ path, baudRate: 115200, autoOpen: false });
  await new Promise((ok, fail) => port.open((err) => (err ? fail(err) : ok())));
  // Modem lines are a hint for USB CDC; ptys and network bridges have none, so ignore failures.
  port.set({ dtr: true, rts: false }, () => {});
  return new DeviceSigner(streamTransport(port, () => new Promise((ok) => port.close(() => ok()))));
}

/** Raw byte stream over TCP, e.g. tools/serial_bridge.py on the PC the board is plugged into. */
export async function openTcp(host, port) {
  const sock = net.connect({ host, port });
  await once(sock, 'connect');
  sock.setNoDelay(true);
  return new DeviceSigner(streamTransport(sock, async () => sock.destroy()));
}

/** `device` is "sim", a serial port path such as /dev/ttyACM0 or COM5, or tcp://host:port. */
export async function openSigner(device) {
  if (!device || device === 'sim') return SimSigner.load();
  if (device.startsWith('tcp://')) {
    const url = new URL(device);
    return openTcp(url.hostname, Number(url.port));
  }
  return openSerial(device);
}
