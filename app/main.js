'use strict';

const { app, BrowserWindow, Tray, Menu, ipcMain, Notification, nativeImage, shell } = require('electron');
const path   = require('path');
const fs     = require('fs');
const http   = require('http');
const crypto = require('crypto');
const { URL, URLSearchParams } = require('url');

// ── constants ─────────────────────────────────────────────────────────────────
const MAL_CLIENT_ID     = 'PLACEHOLDER_MAL_CLIENT_ID';
const ANILIST_CLIENT_ID = 'PLACEHOLDER_ANILIST_CLIENT_ID';

const MAL_BASE       = 'https://api.myanimelist.net/v2';
const MAL_OAUTH_BASE = 'https://myanimelist.net/v1/oauth2';
const AL_BASE        = 'https://graphql.anilist.co';
const CALLBACK_PORT  = 54321;
const CALLBACK_URL   = `http://localhost`;  // must match exactly what is in myanimelist.net/apiconfig

// ── paths ─────────────────────────────────────────────────────────────────────
const IS_PACKED  = app.isPackaged;
const ASSETS_DIR = IS_PACKED
  ? path.join(process.resourcesPath, 'assets')
  : path.join(__dirname, '..', 'assets');

const USER_DATA   = app.getPath('userData');
const CONFIG_FILE = path.join(USER_DATA, 'config.json');
const STATE_FILE  = path.join(USER_DATA, 'state.json');
const NOTIF_FILE  = path.join(USER_DATA, 'notifications.json');
const ICON_PATH   = path.join(ASSETS_DIR, 'icon.png');

fs.mkdirSync(USER_DATA, { recursive: true });

// ── config helpers ────────────────────────────────────────────────────────────
function loadConfig() {
  try { return JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')); } catch { return {}; }
}
function saveConfig(cfg) {
  const tmp = CONFIG_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(cfg, null, 2));
  fs.renameSync(tmp, CONFIG_FILE);
}

// ── state helpers ─────────────────────────────────────────────────────────────
function loadState() {
  try { return JSON.parse(fs.readFileSync(STATE_FILE, 'utf8')); }
  catch { return { anime: {} }; }
}
function saveState(state) {
  const tmp = STATE_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(state, null, 2));
  fs.renameSync(tmp, STATE_FILE);
}

// ── notification history helpers ──────────────────────────────────────────────
const MAX_NOTIFS = 50;

// notifications file format: { items: [...], lastSeenTs: 0 }
function loadNotifFile() {
  try {
    const raw = JSON.parse(fs.readFileSync(NOTIF_FILE, 'utf8'));
    // Handle legacy format (plain array)
    if (Array.isArray(raw)) return { items: raw, lastSeenTs: 0 };
    return { items: raw.items ?? [], lastSeenTs: raw.lastSeenTs ?? 0 };
  } catch { return { items: [], lastSeenTs: 0 }; }
}
function loadNotifications() {
  return loadNotifFile().items;
}
function saveNotifications(items, lastSeenTs) {
  const existing = loadNotifFile();
  fs.writeFileSync(NOTIF_FILE, JSON.stringify({
    items,
    lastSeenTs: lastSeenTs ?? existing.lastSeenTs,
  }, null, 2));
}
function markNotificationsSeen() {
  const { items } = loadNotifFile();
  saveNotifications(items, Date.now());
}
function getUnreadCount() {
  const { items, lastSeenTs } = loadNotifFile();
  return items.filter(n => n.ts > lastSeenTs).length;
}
function pushNotification(entry) {
  const { items, lastSeenTs } = loadNotifFile();
  items.unshift(entry);
  if (items.length > MAX_NOTIFS) items.length = MAX_NOTIFS;
  saveNotifications(items, lastSeenTs);
  sendToRenderer('notification', entry);
}

// ── PKCE helpers ──────────────────────────────────────────────────────────────
function generateCodeVerifier() {
  // RFC 7636: 43–128 unreserved chars [A-Z a-z 0-9 - . _ ~]
  const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~';
  const len = 96;
  const bytes = crypto.randomBytes(len);
  let result = '';
  for (let i = 0; i < len; i++) result += chars[bytes[i] % chars.length];
  return result;
}

function generateCodeChallenge(verifier) {
  // MAL only supports plain method — challenge == verifier
  return verifier;
}

function generateState() {
  return crypto.randomBytes(16).toString('hex');
}

// ── generic HTTPS fetch (Node built-in via global fetch, Electron 31+) ────────
// Electron 31 ships Chromium 126 which exposes the WHATWG fetch globally.
// We use it throughout; for the OAuth token exchange we use the Node http
// module directly because we need to POST url-encoded forms reliably.

function httpsPost(urlStr, body, headers = {}) {
  return new Promise((resolve, reject) => {
    const u = new URL(urlStr);
    const postData = typeof body === 'string' ? body : new URLSearchParams(body).toString();
    const options = {
      hostname: u.hostname,
      path: u.pathname + u.search,
      method: 'POST',
      headers: {
        'Content-Type': 'application/x-www-form-urlencoded',
        'Content-Length': Buffer.byteLength(postData),
        ...headers,
      },
    };
    const req = require('https').request(options, (res) => {
      let data = '';
      res.on('data', chunk => { data += chunk; });
      res.on('end', () => {
        try { resolve({ status: res.statusCode, body: JSON.parse(data) }); }
        catch { resolve({ status: res.statusCode, body: data }); }
      });
    });
    req.on('error', reject);
    req.write(postData);
    req.end();
  });
}

// ── OAuth callback server ─────────────────────────────────────────────────────
// Returns a Promise that resolves with the query params (MAL) or posted
// token data (AniList) when the callback fires, or rejects on timeout.
// mode: 'code' for MAL PKCE, 'token' for AniList implicit

function startCallbackServer(mode) {
  return new Promise((resolve, reject) => {
    let resolved = false;
    const server = http.createServer((req, res) => {
      const reqUrl = new URL(req.url, `http://localhost:${CALLBACK_PORT}`);

      if (mode === 'code' && reqUrl.pathname === '/callback') {
        // MAL sends ?code=...&state=...
        const code  = reqUrl.searchParams.get('code');
        const state = reqUrl.searchParams.get('state');
        if (!code) {
          res.writeHead(400);
          res.end('Missing code parameter.');
          return;
        }
        res.writeHead(200, { 'Content-Type': 'text/html' });
        res.end(`<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{background:#0f0f17;color:#fff;font-family:sans-serif;display:flex;
align-items:center;justify-content:center;height:100vh;margin:0;}
h2{color:#3dbdff;}</style></head><body>
<div><h2>✓ Logged in!</h2><p>You can close this tab and return to MAL Tracker.</p></div>
</body></html>`);
        if (!resolved) {
          resolved = true;
          server.close();
          resolve({ code, state });
        }
      } else if (mode === 'token' && reqUrl.pathname === '/callback') {
        if (req.method === 'POST') {
          // AniList fragment relay: our HTML page POSTs the token here
          let body = '';
          req.on('data', chunk => { body += chunk; });
          req.on('end', () => {
            const params = new URLSearchParams(body);
            const accessToken = params.get('access_token');
            const tokenType   = params.get('token_type');
            if (!accessToken) {
              res.writeHead(400);
              res.end('Missing access_token');
              return;
            }
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end(`<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{background:#0f0f17;color:#fff;font-family:sans-serif;display:flex;
align-items:center;justify-content:center;height:100vh;margin:0;}
h2{color:#02a9ff;}</style></head><body>
<div><h2>✓ Logged in!</h2><p>You can close this tab and return to Anime Tracker.</p></div>
</body></html>`);
            if (!resolved) {
              resolved = true;
              server.close();
              resolve({ accessToken, tokenType });
            }
          });
        } else {
          // GET — serve the relay HTML that reads location.hash and POSTs
          res.writeHead(200, { 'Content-Type': 'text/html' });
          res.end(`<!DOCTYPE html><html><head><meta charset="utf-8">
<style>body{background:#0f0f17;color:#fff;font-family:sans-serif;display:flex;
align-items:center;justify-content:center;height:100vh;margin:0;}</style></head>
<body><p>Completing login…</p>
<script>
(function() {
  var hash = location.hash.substring(1);
  if (!hash) { document.querySelector('p').textContent = 'Error: no token in URL.'; return; }
  fetch('/callback', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: hash
  }).then(function() {
    document.querySelector('p').textContent = 'Logged in! You can close this tab.';
  }).catch(function(e) {
    document.querySelector('p').textContent = 'Error: ' + e.message;
  });
})();
</script></body></html>`);
        }
      } else {
        res.writeHead(404);
        res.end('Not found');
      }
    });

    server.listen(CALLBACK_PORT, '127.0.0.1', () => {});

    server.on('error', (err) => {
      if (!resolved) { resolved = true; reject(err); }
    });

    // 5-minute timeout
    const timer = setTimeout(() => {
      if (!resolved) {
        resolved = true;
        server.close();
        reject(new Error('OAuth callback timed out (5 minutes).'));
      }
    }, 5 * 60 * 1000);

    // Clear timer when server closes cleanly
    server.on('close', () => clearTimeout(timer));
  });
}

// ── MAL OAuth ────────────────────────────────────────────────────────────────
async function doMALLogin() {
  const verifier   = generateCodeVerifier();
  const challenge  = verifier; // MAL uses plain PKCE
  const oauthState = generateState();

  const authUrl = `https://myanimelist.net/v1/oauth2/authorize`
    + `?response_type=code`
    + `&client_id=${encodeURIComponent(MAL_CLIENT_ID)}`
    + `&code_challenge=${encodeURIComponent(challenge)}`
    + `&code_challenge_method=plain`
    + `&state=${oauthState}`;

  return new Promise((resolve, reject) => {
    let done = false;

    const win = new BrowserWindow({
      width: 500, height: 650,
      title: 'Sign in with MyAnimeList',
      autoHideMenuBar: true,
      webPreferences: { nodeIntegration: false, contextIsolation: true },
    });

    function handleCallback(url) {
      if (done) return false;
      if (!url || !url.startsWith('http://localhost')) return false;
      done = true;

      // Close window without triggering the 'closed' reject
      try { win.destroy(); } catch {}

      const parsed = new URL(url);
      const code   = parsed.searchParams.get('code');
      const state  = parsed.searchParams.get('state');

      if (!code) {
        reject(new Error(`No code in MAL redirect. URL was: ${url}`));
        return true;
      }
      if (state !== oauthState) {
        reject(new Error('State mismatch — possible CSRF.'));
        return true;
      }

      // Exchange code for tokens
      httpsPost(`${MAL_OAUTH_BASE}/token`, {
        client_id:     MAL_CLIENT_ID,
        code,
        code_verifier: verifier,
        grant_type:    'authorization_code',
      }).then(async result => {
        if (result.status !== 200 || !result.body.access_token) {
          const msg = result.body?.message || result.body?.error || JSON.stringify(result.body);
          return reject(new Error(`Token exchange failed (${result.status}): ${msg}`));
        }
        const { access_token, refresh_token, expires_in } = result.body;
        const expiresAt = Date.now() + (expires_in ?? 2592000) * 1000;
        let username = '', avatar = '';
        try {
          const me = await fetch(`${MAL_BASE}/users/@me?fields=name,picture`, {
            headers: { 'Authorization': `Bearer ${access_token}` },
            signal: AbortSignal.timeout(10_000),
          });
          if (me.ok) { const d = await me.json(); username = d.name ?? ''; avatar = d.picture ?? ''; }
        } catch {}
        const cfg = loadConfig();
        cfg.platform    = 'mal';
        cfg.malUsername = username;
        cfg.malAvatar   = avatar;
        cfg.mal = { accessToken: access_token, refreshToken: refresh_token, expiresAt };
        saveConfig(cfg);
        resolve({ ok: true, username, avatar });
      }).catch(e => reject(new Error('Token exchange error: ' + e.message)));
      return true;
    }

    // Catch redirect at every possible Electron event
    win.webContents.on('will-redirect',  (e, url) => { if (handleCallback(url)) e.preventDefault(); });
    win.webContents.on('will-navigate',  (e, url) => { if (handleCallback(url)) e.preventDefault(); });
    win.webContents.on('did-navigate',   (_, url) => { handleCallback(url); });
    // MAL sometimes redirects via a failed page load to localhost
    win.webContents.on('did-fail-load',  (_, _code, _desc, url) => { handleCallback(url); });

    win.on('closed', () => {
      if (!done) reject(new Error('Login window closed before completing.'));
    });

    win.loadURL(authUrl);
  });
}
async function doAniListLogin() {
  const authUrl = `https://anilist.co/api/v2/oauth/authorize`
    + `?client_id=${encodeURIComponent(ANILIST_CLIENT_ID)}`
    + `&redirect_uri=${encodeURIComponent(CALLBACK_URL)}`
    + `&response_type=token`;

  return new Promise((resolve, reject) => {
    let done = false;

    const win = new BrowserWindow({
      width: 520, height: 700,
      title: 'Sign in with AniList',
      autoHideMenuBar: true,
      webPreferences: { nodeIntegration: false, contextIsolation: true },
    });

    function handleCallback(url) {
      if (done) return false;
      if (!url || !url.startsWith(CALLBACK_URL)) return false;
      done = true;
      try { win.destroy(); } catch {}

      // AniList uses fragment: http://localhost:54321/callback#access_token=...
      const hash = url.includes('#') ? url.split('#')[1] : '';
      const params = new URLSearchParams(hash);
      const accessToken = params.get('access_token');
      if (!accessToken) {
        reject(new Error('No access_token in AniList redirect.'));
        return true;
      }

      alQuery('query { Viewer { id name avatar { large } } }', {}, accessToken)
        .then(res => {
          const username = res?.data?.Viewer?.name ?? '';
          const avatar   = res?.data?.Viewer?.avatar?.large ?? '';
          const cfg = loadConfig();
          cfg.platform        = 'anilist';
          cfg.anilistUsername = username;
          cfg.anilistAvatar   = avatar;
          cfg.anilist = { accessToken };
          saveConfig(cfg);
          resolve({ ok: true, username, avatar });
        })
        .catch(e => reject(new Error('AniList viewer fetch failed: ' + e.message)));
      return true;
    }

    win.webContents.on('will-redirect', (e, url) => { if (handleCallback(url)) e.preventDefault(); });
    win.webContents.on('will-navigate',  (e, url) => { if (handleCallback(url)) e.preventDefault(); });
    win.webContents.on('did-navigate',   (_, url) => { handleCallback(url); });
    win.webContents.on('did-fail-load',  (_, _c, _d, url) => { handleCallback(url); });

    win.on('closed', () => {
      if (!done) reject(new Error('Login window closed before completing.'));
    });

    win.loadURL(authUrl);
  });
}
// ── MAL API fetch helper ──────────────────────────────────────────────────────
// Wraps fetch() with Bearer auth, throttling, and retry logic.
const MAL_MIN_GAP_MS = 300;
const malStamps = [];
let malLastCall = 0;

async function malThrottle() {
  const now = Date.now();
  while (malStamps.length && now - malStamps[0] > 60_000) malStamps.shift();
  const gap = now - malLastCall;
  if (gap < MAL_MIN_GAP_MS) await sleep(MAL_MIN_GAP_MS - gap);
  malLastCall = Date.now();
  malStamps.push(malLastCall);
}

async function malFetch(url, accessToken, attempt = 0) {
  await malThrottle();
  let res;
  try {
    res = await fetch(url, {
      headers: { 'Authorization': `Bearer ${accessToken}`, 'Accept': 'application/json' },
      signal: AbortSignal.timeout(20_000),
    });
  } catch (err) {
    if (attempt < 3) { await sleep(2_000 * (attempt + 1)); return malFetch(url, accessToken, attempt + 1); }
    throw new Error(`MAL network error: ${err?.cause?.code || err.message}`);
  }
  if (res.status === 401) throw new Error('MAL token expired or invalid — please log in again.');
  if (res.status === 429 || res.status >= 500) {
    if (attempt < 3) { await sleep(3_000 * (attempt + 1)); return malFetch(url, accessToken, attempt + 1); }
    throw new Error(`MAL API returned ${res.status}`);
  }
  if (!res.ok) throw new Error(`MAL API returned ${res.status} for ${url}`);
  return res.json();
}

// ── AniList GraphQL helper ────────────────────────────────────────────────────
async function alQuery(query, variables = {}, accessToken = null, attempt = 0) {
  const headers = { 'Content-Type': 'application/json', 'Accept': 'application/json' };
  if (accessToken) headers['Authorization'] = `Bearer ${accessToken}`;
  let res;
  try {
    res = await fetch(AL_BASE, {
      method: 'POST',
      headers,
      body: JSON.stringify({ query, variables }),
      signal: AbortSignal.timeout(20_000),
    });
  } catch (err) {
    if (attempt < 3) { await sleep(2_000 * (attempt + 1)); return alQuery(query, variables, accessToken, attempt + 1); }
    throw new Error(`AniList network error: ${err?.cause?.code || err.message}`);
  }
  if (res.status === 429) {
    const retryAfter = parseInt(res.headers.get('retry-after') ?? '10', 10);
    if (attempt < 3) { await sleep(retryAfter * 1000); return alQuery(query, variables, accessToken, attempt + 1); }
    throw new Error('AniList rate limit exceeded');
  }
  if (res.status >= 500) {
    if (attempt < 3) { await sleep(3_000 * (attempt + 1)); return alQuery(query, variables, accessToken, attempt + 1); }
    throw new Error(`AniList returned ${res.status}`);
  }
  return res.json();
}

async function refreshMALTokenIfNeeded(cfg) {
  const mal = cfg.mal;
  if (!mal?.accessToken) throw new Error('Not logged in to MAL.');
  // Refresh if token expires within 7 days
  if (mal.expiresAt && (mal.expiresAt - Date.now()) < 7 * 24 * 3600_000) {
    if (!mal.refreshToken) return mal.accessToken; // can't refresh, use what we have
    try {
      const result = await httpsPost(`${MAL_OAUTH_BASE}/token`, {
        client_id:     MAL_CLIENT_ID,
        grant_type:    'refresh_token',
        refresh_token: mal.refreshToken,
      });
      if (result.status === 200 && result.body.access_token) {
        mal.accessToken  = result.body.access_token;
        mal.refreshToken = result.body.refresh_token ?? mal.refreshToken;
        mal.expiresAt    = Date.now() + (result.body.expires_in ?? 2592000) * 1000;
        cfg.mal = mal;
        saveConfig(cfg);
      }
    } catch { /* non-fatal — use existing token */ }
  }
  return mal.accessToken;
}

async function getMALWatchingList(accessToken) {
  const entries = [];
  let url = `${MAL_BASE}/users/@me/animelist`
    + `?status=watching&limit=100`
    + `&fields=num_episodes,main_picture,status,list_status,broadcast,start_date`;

  while (url) {
    const data = await malFetch(url, accessToken);
    for (const e of data.data ?? []) {
      const node = e.node ?? {};
      const ls   = e.list_status ?? {};

      let status = 'unknown';
      if (node.status === 'currently_airing')  status = 'currently_airing';
      else if (node.status === 'finished_airing') status = 'finished_airing';
      else if (node.status === 'not_yet_aired')   status = 'not_yet_aired';

      entries.push({
        id:                   `mal:${node.id}`,
        malId:                node.id ?? null,
        alId:                 null,
        title:                node.title || `#${node.id}`,
        imageUrl:             node.main_picture?.medium || node.main_picture?.large || '',
        watchedEpisodes:      ls.num_episodes_watched ?? 0,
        totalEpisodes:        node.num_episodes || null,
        status,
        nextAiringEpisodeNum: null,
        nextAiringAt:         null,
        startDate:            node.start_date ?? null,
        broadcastDay:         node.broadcast?.day_of_the_week ?? null,
        broadcastTime:        node.broadcast?.start_time ?? null,
      });
    }
    const next = data.paging?.next;
    url = next || null;
  }
  return entries;
}

// ── AniList watching list ─────────────────────────────────────────────────────
const AL_WATCHLIST_QUERY = `
query ($userId: Int, $page: Int) {
  Page(page: $page, perPage: 50) {
    pageInfo { hasNextPage }
    mediaList(userId: $userId, status: CURRENT, type: ANIME) {
      progress
      media {
        id
        idMal
        title { romaji english }
        coverImage { large medium }
        episodes
        status
        nextAiringEpisode { airingAt timeUntilAiring episode }
      }
    }
  }
}`;

async function getAniListViewerId(accessToken) {
  const res = await alQuery('query { Viewer { id name avatar { large } } }', {}, accessToken);
  const viewer = res?.data?.Viewer;
  if (!viewer) throw new Error('Could not fetch AniList viewer info.');
  return { id: viewer.id, name: viewer.name, avatar: viewer.avatar?.large ?? '' };
}

function normalizeALEntry(item) {
  const media = item.media;
  const nae   = media.nextAiringEpisode;

  let status = 'unknown';
  if (media.status === 'RELEASING')       status = 'currently_airing';
  else if (media.status === 'FINISHED')   status = 'finished_airing';
  else if (media.status === 'NOT_YET_RELEASED') status = 'not_yet_aired';

  return {
    id:                   `al:${media.id}`,
    malId:                media.idMal ?? null,
    alId:                 media.id,
    title:                media.title?.english || media.title?.romaji || `#${media.id}`,
    imageUrl:             media.coverImage?.large || media.coverImage?.medium || '',
    watchedEpisodes:      item.progress ?? 0,
    totalEpisodes:        media.episodes ?? null,
    status,
    nextAiringEpisodeNum: nae?.episode ?? null,
    nextAiringAt:         nae?.airingAt ?? null,
    startDate:            null,
    broadcastDay:         null,
    broadcastTime:        null,
  };
}

async function getAniListWatchingList(accessToken) {
  const viewer = await getAniListViewerId(accessToken);
  const userId = viewer.id;
  const entries = [];
  let page = 1;
  let hasNextPage = true;

  while (hasNextPage) {
    const res = await alQuery(AL_WATCHLIST_QUERY, { userId, page }, accessToken);
    const pageData = res?.data?.Page;
    if (!pageData) break;

    for (const item of pageData.mediaList ?? []) {
      entries.push(normalizeALEntry(item));
    }

    hasNextPage = pageData.pageInfo?.hasNextPage ?? false;
    page++;
  }

  return entries;
}

// ── AniList enrichment for MAL list ──────────────────────────────────────────
const AL_ENRICH_QUERY = `
query ($idMal: Int) {
  Media(idMal: $idMal, type: ANIME) {
    id
    idMal
    nextAiringEpisode { airingAt timeUntilAiring episode }
    episodes
    status
  }
}`;

async function enrichMALEntriesFromAniList(entries) {
  // Only enrich entries that have a malId and might benefit (airing or unknown)
  const toEnrich = entries.filter(e => e.malId && e.status !== 'finished_airing');

  // Run in batches of 5
  const CONCURRENCY = 5;
  for (let i = 0; i < toEnrich.length; i += CONCURRENCY) {
    const batch = toEnrich.slice(i, i + CONCURRENCY);
    await Promise.all(batch.map(async (entry) => {
      try {
        const res = await alQuery(AL_ENRICH_QUERY, { idMal: entry.malId });
        const media = res?.data?.Media;
        if (!media) return;

        const nae = media.nextAiringEpisode;
        if (nae) {
          entry.nextAiringEpisodeNum = nae.episode ?? null;
          entry.nextAiringAt         = nae.airingAt ?? null;
        }
        // Also update alId for MAL entries
        if (media.id) entry.alId = media.id;

        // If AniList says FINISHED and we didn't know, update
        if (media.status === 'FINISHED' && entry.status !== 'finished_airing') {
          entry.status = 'finished_airing';
          if (media.episodes) entry.totalEpisodes = media.episodes;
        }
      } catch {
        // silent fallback — entry keeps its broadcast-based estimate
      }
    }));
    // Small gap between batches to be polite to AniList
    if (i + CONCURRENCY < toEnrich.length) await sleep(300);
  }

  return entries;
}

// ── Fallback calc helpers ─────────────────────────────────────────────────────
function calcAiredEpisodes(startDate, broadcastDay, broadcastTime, totalEpisodes) {
  if (!startDate || !broadcastDay) return null;
  const days = { sunday:0, monday:1, tuesday:2, wednesday:3, thursday:4, friday:5, saturday:6 };
  const broadcastDayNum = days[broadcastDay.toLowerCase()];
  if (broadcastDayNum === undefined) return null;

  const [y, m, d] = startDate.split('-').map(Number);
  const startMs = Date.UTC(y, m - 1, d);
  const startDow = new Date(startMs).getUTCDay();
  const daysToFirst = (broadcastDayNum - startDow + 7) % 7;
  const ep1Ms = startMs + daysToFirst * 86_400_000;

  const nowMs = Date.now() + 9 * 3600_000; // JST
  if (nowMs < ep1Ms) return 0;

  let airOffsetMs = 0;
  if (broadcastTime) {
    const [hh, mm] = broadcastTime.split(':').map(Number);
    airOffsetMs = (hh * 60 + mm) * 60_000;
  }

  const elapsed = nowMs - (ep1Ms + airOffsetMs);
  if (elapsed < 0) return 0;
  const aired = Math.floor(elapsed / (7 * 86_400_000)) + 1;
  return Math.min(aired, totalEpisodes ?? aired);
}

function calcNextEpisodeMs(startDate, broadcastDay, broadcastTime, totalEpisodes, airedSoFar) {
  if (!startDate || !broadcastDay) return null;
  if (totalEpisodes && airedSoFar >= totalEpisodes) return null;

  const days = { sunday:0, monday:1, tuesday:2, wednesday:3, thursday:4, friday:5, saturday:6 };
  const broadcastDayNum = days[broadcastDay.toLowerCase()];
  if (broadcastDayNum === undefined) return null;

  const [y, m, d] = startDate.split('-').map(Number);
  const startMs = Date.UTC(y, m - 1, d);
  const startDow = new Date(startMs).getUTCDay();
  const daysToFirst = (broadcastDayNum - startDow + 7) % 7;
  const ep1DayMs = startMs + daysToFirst * 86_400_000;

  let airOffsetMs = 0;
  if (broadcastTime) {
    const [hh, mm] = broadcastTime.split(':').map(Number);
    airOffsetMs = (hh * 60 + mm) * 60_000;
  }

  const ep1AirJst = ep1DayMs + airOffsetMs;
  const nowJst    = Date.now() + 9 * 3600_000;

  if (nowJst < ep1AirJst) return ep1AirJst - 9 * 3600_000;

  const nextJst = ep1AirJst + airedSoFar * 7 * 86_400_000;
  if (nextJst <= nowJst) return null;
  return nextJst - 9 * 3600_000;
}

// ── Episode aired calculation (priority order per spec) ───────────────────────
function calcAiredSoFar(entry) {
  // 1. Exact from AniList nextAiringEpisode
  if (entry.nextAiringEpisodeNum != null) {
    return entry.nextAiringEpisodeNum - 1;
  }
  // 2. Finished shows
  if (entry.status === 'finished_airing' && entry.totalEpisodes) {
    return entry.totalEpisodes;
  }
  // 3. Weekly broadcast estimate
  const est = calcAiredEpisodes(entry.startDate, entry.broadcastDay, entry.broadcastTime, entry.totalEpisodes);
  if (est != null) return est;

  return 0;
}

// ── Next episode timestamp (priority order per spec) ─────────────────────────
function calcNextEpMs(entry, airedSoFar) {
  // 1. Exact from AniList
  if (entry.nextAiringAt != null) {
    return { ms: entry.nextAiringAt * 1000, source: 'anilist' };
  }
  // 2. Weekly broadcast estimate
  const ms = calcNextEpisodeMs(
    entry.startDate, entry.broadcastDay, entry.broadcastTime,
    entry.totalEpisodes, airedSoFar
  );
  return ms != null ? { ms, source: 'estimate' } : { ms: null, source: 'estimate' };
}

// ── Tracker cycle ─────────────────────────────────────────────────────────────
async function runCycle(sendLog) {
  const cfg = loadConfig();
  const platform = cfg.platform;
  if (!platform) throw new Error('No platform configured — please log in first.');

  let list;
  if (platform === 'mal') {
    sendLog('Refreshing MAL token if needed…');
    const accessToken = await refreshMALTokenIfNeeded(cfg);
    sendLog('Fetching MAL watching list…');
    list = await getMALWatchingList(accessToken);
    sendLog(`Found ${list.length} anime. Enriching with AniList airing data…`);
    list = await enrichMALEntriesFromAniList(list);
  } else if (platform === 'anilist') {
    if (!cfg.anilist?.accessToken) throw new Error('Not logged in to AniList.');
    sendLog('Fetching AniList watching list…');
    list = await getAniListWatchingList(cfg.anilist.accessToken);
  } else {
    throw new Error(`Unknown platform: ${platform}`);
  }

  sendLog(`Processing ${list.length} entries…`);

  const state = loadState();
  const events = [];

  for (const entry of list) {
    const key = entry.id; // 'mal:12345' or 'al:67890'
    const st  = state.anime[key] ?? { title: entry.title, lastNotifiedEp: 0, airedSoFar: 0 };
    state.anime[key] = st;
    st.title = entry.title;

    const airedSoFar = calcAiredSoFar(entry);
    st.airedSoFar = airedSoFar;

    if (airedSoFar <= 0) continue;

    // Skip finished shows — only notify for currently airing
    if (entry.status === 'finished_airing' || entry.status === 'FINISHED') {
      st.lastNotifiedEp = airedSoFar;
      continue;
    }
    // Skip shows the user hasn't started yet
    if ((entry.watchedEpisodes ?? 0) === 0) {
      st.lastNotifiedEp = airedSoFar;
      continue;
    }

    // First time seeing this show — smart baseline.
    // Set lastNotifiedEp = watchedEpisodes, not airedSoFar.
    // If user is already behind (watched < aired), notify immediately on this first run.
    if (st.lastNotifiedEp === 0) {
      const watched = entry.watchedEpisodes ?? 0;
      if (airedSoFar > watched) {
        // Already behind — notify right away
        st.lastNotifiedEp = airedSoFar;
        events.push({ entry, episode: airedSoFar, watched });
      } else {
        // Caught up — baseline silently
        st.lastNotifiedEp = airedSoFar;
      }
      continue;
    }

    if (airedSoFar > st.lastNotifiedEp && entry.watchedEpisodes < airedSoFar) {
      st.lastNotifiedEp = airedSoFar;
      events.push({
        entry,
        episode: airedSoFar,
        watched: entry.watchedEpisodes,
      });
    } else if (airedSoFar > st.lastNotifiedEp) {
      // User already watched but we hadn't recorded it — update silently
      st.lastNotifiedEp = airedSoFar;
    }
  }

  // Prune entries no longer on the watching list
  const activeKeys = new Set(list.map(e => e.id));
  for (const key of Object.keys(state.anime)) {
    if (!activeKeys.has(key)) delete state.anime[key];
  }

  saveState(state);

  return { events, list, state };
}

// ── Window & tray ─────────────────────────────────────────────────────────────
let mainWindow = null;
let tray       = null;
let checkTimer = null;
let isRunning  = false;

function createWindow() {
  mainWindow = new BrowserWindow({
    width:     920,
    height:    640,
    minWidth:  720,
    minHeight: 500,
    frame:          false,
    show:           false,
    backgroundColor: '#0f0f17',
    icon: ICON_PATH,
    webPreferences: {
      preload:          path.join(__dirname, 'preload.js'),
      contextIsolation: true,
      nodeIntegration:  false,
    },
  });
  mainWindow.loadFile(path.join(__dirname, 'ui', 'index.html'));
  mainWindow.once('ready-to-show', () => {
    mainWindow.show();
    mainWindow.focus();
  });
  mainWindow.on('close', (e) => {
    e.preventDefault();
    mainWindow.hide();
  });
}

function createTray() {
  const icon = nativeImage.createFromPath(ICON_PATH).resize({ width: 16, height: 16 });
  tray = new Tray(icon);
  tray.setToolTip('MAL Episode Notifier');
  updateTrayMenu();
  tray.on('click', () => { mainWindow?.show(); mainWindow?.focus(); });
}

function updateTrayMenu() {
  const menu = Menu.buildFromTemplate([
    { label: isRunning ? '● Checking for new episodes' : '○ Checker stopped', enabled: false },
    { type: 'separator' },
    { label: 'Open', click: () => { mainWindow?.show(); mainWindow?.focus(); } },
    { label: 'Quit', click: () => { app.exit(0); } },
  ]);
  tray?.setContextMenu(menu);
}

function sendToRenderer(channel, ...args) {
  mainWindow?.webContents?.send(channel, ...args);
}

function fireNotification(title, episode, imageUrl, malId, alId) {
  const entry = { title, episode, imageUrl, malId: malId ?? null, alId: alId ?? null, ts: Date.now() };
  pushNotification(entry);

  if (!Notification.isSupported()) return;
  const n = new Notification({
    title:       `${title} — new episode!`,
    body:        `Episode ${episode} is out. Go watch it!`,
    icon:        imageUrl || ICON_PATH,
    timeoutType: 'default',
  });
  n.on('click', () => { mainWindow?.show(); mainWindow?.focus(); });
  n.show();
}

async function doCheck() {
  sendToRenderer('status', { running: true, checking: true });
  try {
    const { events } = await runCycle((msg) => sendToRenderer('log', msg));
    for (const ev of events) {
      const { entry, episode, watched } = ev;
      sendToRenderer('log', `🔔 ${entry.title} — Episode ${episode} is out! (you've watched ${watched})`);
      fireNotification(entry.title, episode, entry.imageUrl, entry.malId, entry.alId);
    }
    if (events.length === 0) sendToRenderer('log', '✓ No new episodes this cycle.');
  } catch (e) {
    sendToRenderer('log', '❌ Cycle error: ' + e.message);
  }
  sendToRenderer('status', { running: true, checking: false });
}

function startChecker(intervalMinutes) {
  stopChecker();
  isRunning = true;
  updateTrayMenu();
  setTimeout(doCheck, 1500);
  checkTimer = setInterval(doCheck, Math.max(10, intervalMinutes) * 60_000);
  sendToRenderer('status', { running: true, checking: false });
}

function stopChecker() {
  if (checkTimer) { clearInterval(checkTimer); checkTimer = null; }
  isRunning = false;
  updateTrayMenu();
  sendToRenderer('status', { running: false, checking: false });
}

// ── IPC handlers ──────────────────────────────────────────────────────────────

// Auth
ipcMain.handle('login-mal', async () => {
  try {
    const result = await doMALLogin();
    return result;
  } catch (e) {
    return { error: e.message };
  }
});

ipcMain.handle('login-anilist', async () => {
  try {
    const result = await doAniListLogin();
    return result;
  } catch (e) {
    return { error: e.message };
  }
});

ipcMain.handle('logout', () => {
  stopChecker();
  const cfg = loadConfig();
  delete cfg.platform;
  delete cfg.mal;
  delete cfg.anilist;
  delete cfg.malUsername;
  delete cfg.malAvatar;
  delete cfg.anilistUsername;
  delete cfg.anilistAvatar;
  saveConfig(cfg);
  return { ok: true };
});

ipcMain.handle('get-auth-status', () => {
  const cfg = loadConfig();
  if (!cfg.platform) return { loggedIn: false };
  if (cfg.platform === 'mal') {
    return {
      loggedIn:  !!(cfg.mal?.accessToken),
      platform:  'mal',
      username:  cfg.malUsername ?? '',
      avatar:    cfg.malAvatar ?? '',
    };
  }
  if (cfg.platform === 'anilist') {
    return {
      loggedIn:  !!(cfg.anilist?.accessToken),
      platform:  'anilist',
      username:  cfg.anilistUsername ?? '',
      avatar:    cfg.anilistAvatar ?? '',
    };
  }
  return { loggedIn: false };
});

// Checker control
ipcMain.handle('start', (_, { intervalMinutes } = {}) => {
  const cfg = loadConfig();
  cfg.intervalMinutes = intervalMinutes ?? cfg.intervalMinutes ?? 30;
  saveConfig(cfg);
  startChecker(cfg.intervalMinutes);
  return { ok: true };
});

ipcMain.handle('stop', () => { stopChecker(); return { ok: true }; });

ipcMain.handle('check-now', () => { doCheck(); return { ok: true }; });

ipcMain.handle('get-status', () => ({ running: isRunning }));

// List
ipcMain.handle('get-list', async () => {
  const cfg = loadConfig();
  if (!cfg.platform) return [];

  try {
    let list;
    if (cfg.platform === 'mal') {
      const accessToken = await refreshMALTokenIfNeeded(cfg);
      list = await getMALWatchingList(accessToken);
      list = await enrichMALEntriesFromAniList(list);
    } else {
      list = await getAniListWatchingList(cfg.anilist.accessToken);
    }

    const state = loadState();
    return list.map(entry => {
      const st        = state.anime[entry.id] ?? {};
      const airedSoFar = calcAiredSoFar(entry);
      const { ms: nextEpMs, source } = calcNextEpMs(entry, airedSoFar);
      return {
        ...entry,
        airedSoFar,
        lastNotifiedEp: st.lastNotifiedEp ?? 0,
        nextEpMs:       nextEpMs ?? null,
        source,
      };
    });
  } catch { return []; }
});

// Config
ipcMain.handle('get-config', () => loadConfig());

ipcMain.handle('save-config', (_, { intervalMinutes, autostart }) => {
  const cfg = loadConfig();
  if (intervalMinutes !== undefined) cfg.intervalMinutes = intervalMinutes;
  if (autostart       !== undefined) cfg.autostart       = autostart;
  saveConfig(cfg);
  return { ok: true };
});

// URL / navigation
ipcMain.handle('open-url', (_, url) => {
  if (typeof url === 'string' && url.startsWith('https://')) {
    shell.openExternal(url);
  }
});

ipcMain.handle('open-mal', (_, malId) => {
  shell.openExternal(`https://myanimelist.net/anime/${malId}`);
});

ipcMain.handle('open-al', (_, alId) => {
  shell.openExternal(`https://anilist.co/anime/${alId}`);
});

// Notifications
ipcMain.handle('get-notifications', () => {
  const { items, lastSeenTs } = loadNotifFile();
  return { items, unreadCount: items.filter(n => n.ts > lastSeenTs).length };
});
ipcMain.handle('mark-notifications-seen', () => {
  markNotificationsSeen();
  return { ok: true };
});

ipcMain.handle('clear-notifications', () => {
  saveNotifications([], Date.now());
  return { ok: true };
});

ipcMain.handle('test-notification', () => {
  fireNotification('Test Anime', 99, '', null, null);
  return { ok: true };
});

// Misc
ipcMain.handle('uninstall', () => {
  stopChecker();
  try { fs.rmSync(USER_DATA, { recursive: true, force: true }); } catch {}
  app.exit(0);
});

ipcMain.on('window-minimize', () => mainWindow?.minimize());
ipcMain.on('window-close',    () => mainWindow?.hide());

// ── App lifecycle ─────────────────────────────────────────────────────────────
app.whenReady().then(() => {
  createWindow();
  createTray();

  const cfg = loadConfig();
  if (cfg.platform && cfg.autostart !== false) {
    mainWindow.once('ready-to-show', () => {
      startChecker(cfg.intervalMinutes ?? 30);
    });
  }
});

app.on('window-all-closed', (e) => e.preventDefault());
