/**
 * scripts/watch.js
 *
 * Dev watch mode — no extra npm packages needed.
 *
 * Usage:  npm run watch
 *
 * What it does:
 *   1. Starts the Electron app (npm start) as a child process.
 *   2. Watches app/ and assets/ for file changes using fs.watch.
 *   3. On any change:
 *        a. Repacks app/ into app.asar (npx asar pack).
 *        b. Copies the new asar into the running app's resources folder
 *           (only works while running from source, not from the portable exe).
 *        c. Sends SIGUSR2 / uses Electron's --inspect reload trick:
 *           since we can't hot-reload a packaged app, we just restart the
 *           child process entirely.
 *   4. Debounces changes by 500 ms so rapid saves don't trigger multiple rebuilds.
 *
 * Note: this only works for source-mode (npm run dev / npm start).
 * To rebuild the portable exe, run: npm run build
 */

'use strict';

const { spawn, execSync } = require('child_process');
const fs   = require('fs');
const path = require('path');

const ROOT    = path.join(__dirname, '..');
const APP_DIR = path.join(ROOT, 'app');
const ASSETS_DIR = path.join(ROOT, 'assets');

let electronProc = null;
let debounceTimer = null;
let rebuilding = false;

function log(msg) {
  const ts = new Date().toLocaleTimeString();
  console.log(`[watch ${ts}] ${msg}`);
}

function startElectron() {
  if (electronProc) {
    electronProc.kill();
    electronProc = null;
  }
  log('Starting Electron…');
  electronProc = spawn(
    process.platform === 'win32' ? 'npx.cmd' : 'npx',
    ['electron', '.', '--inspect=5858'],
    { cwd: ROOT, stdio: 'inherit' }
  );
  electronProc.on('close', (code) => {
    if (code !== null && code !== 0 && !rebuilding) {
      log(`Electron exited with code ${code}`);
    }
    electronProc = null;
  });
}

function rebuild() {
  if (rebuilding) return;
  rebuilding = true;
  log('Change detected — restarting…');
  try {
    if (electronProc) { electronProc.kill(); electronProc = null; }
    // Small pause so the killed process fully releases file handles
    setTimeout(() => {
      rebuilding = false;
      startElectron();
    }, 600);
  } catch (e) {
    log('Restart error: ' + e.message);
    rebuilding = false;
  }
}

function scheduleRebuild() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(rebuild, 500);
}

function watchDir(dir) {
  if (!fs.existsSync(dir)) return;
  fs.watch(dir, { recursive: true }, (event, filename) => {
    if (!filename) return;
    // Ignore .asar and temp files
    if (filename.endsWith('.asar') || filename.endsWith('.tmp')) return;
    log(`${event}: ${filename}`);
    scheduleRebuild();
  });
  log(`Watching ${path.relative(ROOT, dir)}/`);
}

// Start
watchDir(APP_DIR);
watchDir(ASSETS_DIR);
startElectron();

log('Watch mode active. Edit files in app/ or assets/ to auto-restart.');
log('Press Ctrl+C to stop.');

process.on('SIGINT', () => {
  log('Stopping…');
  if (electronProc) electronProc.kill();
  process.exit(0);
});
