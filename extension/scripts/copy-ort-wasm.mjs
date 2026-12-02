import { copyFileSync, existsSync, mkdirSync, readdirSync, rmSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const extRoot = resolve(__dirname, '..');
const targetDir = join(extRoot, 'public', 'ort-wasm');

rmSync(targetDir, { recursive: true, force: true });
mkdirSync(targetDir, { recursive: true });

const srcDir = join(extRoot, 'node_modules', 'onnxruntime-web', 'dist');

let copied = 0;
if (existsSync(srcDir)) {
  for (const file of readdirSync(srcDir)) {
    if (
      file.startsWith('ort-wasm') &&
      (file.endsWith('.wasm') || file.endsWith('.mjs') || file.endsWith('.js'))
    ) {
      copyFileSync(join(srcDir, file), join(targetDir, file));
      copied += 1;
    }
  }
}

console.log(`[copy-ort-wasm] Copied ${copied} runtime asset(s) to ${targetDir}`);
