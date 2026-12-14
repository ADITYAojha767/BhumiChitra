import { execFileSync, spawn } from 'node:child_process';
import { resolve } from 'node:path';

const nodeBin = process.execPath;
const tscBin = resolve('node_modules/typescript/bin/tsc');
const viteBin = resolve('node_modules/vite/bin/vite.js');

// Compile backend TypeScript -> dist-server so NodeNext `.js` imports resolve natively
execFileSync(nodeBin, [tscBin, '-p', 'tsconfig.server.json'], {
  stdio: 'inherit'
});

const serverEnv = {
  ...process.env,
  PORT: process.env.PORT || '3001',
  PGLITE_DATA_DIR: process.env.PGLITE_DATA_DIR || '.data/bhumi-chitra-pg',
  OUTBOX_POLL_INTERVAL_MS: process.env.OUTBOX_POLL_INTERVAL_MS || '1500'
};

const backend = spawn(nodeBin, ['dist-server/server/src/index.js'], {
  stdio: 'inherit',
  env: serverEnv
});

const frontend = spawn(
  nodeBin,
  [viteBin, '--port', '4173', '--strictPort', '--host', '127.0.0.1'],
  {
    stdio: 'inherit',
    env: process.env
  }
);

let shuttingDown = false;
function shutdown(code = 0) {
  if (shuttingDown) return;
  shuttingDown = true;
  backend.kill('SIGTERM');
  frontend.kill('SIGTERM');
  process.exit(code);
}

backend.on('exit', (code) => {
  if (!shuttingDown) {
    shutdown(code ?? 1);
  }
});

frontend.on('exit', (code) => {
  if (!shuttingDown) {
    shutdown(code ?? 1);
  }
});

process.on('SIGINT', () => shutdown(0));
process.on('SIGTERM', () => shutdown(0));
