// The Stellar SDK's XDR code uses Node's Buffer; give the browser one before it loads.
import { Buffer } from 'buffer';

globalThis.Buffer ??= Buffer;
