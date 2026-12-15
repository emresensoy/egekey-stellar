// Web page build: `npm run web` (dev server) and `npm run web:build` (static files in web/dist).
import { copyFileSync, existsSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';

const here = dirname(fileURLToPath(import.meta.url));
const contract = join(here, '..', 'target', 'wasm32v1-none', 'release', 'egekey_account.wasm');

// Ship the local contract build, if there is one, so the page can upload it
// when testnet does not have that code (for example after a testnet reset).
if (existsSync(contract)) copyFileSync(contract, join(here, 'web', 'public', 'egekey_account.wasm'));

export default defineConfig({
  root: join(here, 'web'),
  base: './',
  build: { outDir: 'dist', emptyOutDir: true, target: 'es2022' },
  server: { fs: { allow: [here] } },
});
