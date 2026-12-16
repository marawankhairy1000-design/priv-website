// MARAWAN APP V12 — Node.js 20+ (Playwright rendering + HTTP fallback + fingerprint + WebSocket capture)
'use strict';
const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const dns = require('node:dns').promises;
const net = require('node:net');
const crypto = require('node:crypto');
const cheerio = require('cheerio');
const acorn = require('acorn');
const postcss = require('postcss');
const prettier = require('prettier');
const luaparse = require('luaparse');
const JSZip = require('jszip');

const PORT = Number(process.env.PORT || 3000);
const ROOT = __dirname;
const MAX_BODY = 4 * 1024 * 1024;
const MAX_FILE = 4 * 1024 * 1024;
const MAX_TOTAL = 30 * 1024 * 1024;
const MAX_PAGES = 12;
const MAX_ASSETS = 140;
const TIMEOUT = 15000;
const BROWSER_MODE = String(process.env.BROWSER_RENDERING || 'auto').toLowerCase();
const BROWSER_PAGE_TIMEOUT = 20000;
let browserPromise = null;
let browserUnavailableReason = null;
const rate = new Map();
const snapshots = new Map();
const SNAPSHOT_TTL = 15 * 60 * 1000;
const SNAPSHOT_LIMIT = 3;
const SCAN_BUDGET = 85000;
const MAX_CONCURRENT_SCANS = 2;
let activeScans = 0;

// ============ FINGERPRINT SIGNATURES ============
const SIGNATURES = [
  { name: 'WordPress', cat: 'cms', lang: 'php', headers: { 'x-powered-by': /wordpress/i }, html: [/wp-content|wp-includes|wp-json/i], cookies: [/wordpress_/i], meta: { generator: /wordpress/i } },
  { name: 'Drupal', cat: 'cms', lang: 'php', headers: { 'x-generator': /drupal/i }, html: [/drupal-settings|sites\/default\/files/i] },
  { name: 'Joomla', cat: 'cms', lang: 'php', html: [/\/media\/jui\/|joomla/i], meta: { generator: /joomla/i } },
  { name: 'Shopify', cat: 'ecommerce', lang: 'ruby', headers: { 'x-shopify-stage': /.+/ }, html: [/cdn\.shopify\.com|shopify\.theme/i], cookies: [/_shopify_/i] },
  { name: 'WooCommerce', cat: 'ecommerce', lang: 'php', html: [/woocommerce/i], cookies: [/woocommerce_/i] },
  { name: 'Next.js', cat: 'framework', lang: 'node', headers: { 'x-powered-by': /next/i }, html: [/__NEXT_DATA__|_next\/static/i], scripts: [/_next\//] },
  { name: 'Nuxt', cat: 'framework', lang: 'node', html: [/__NUXT__|_nuxt\//i], scripts: [/_nuxt\//] },
  { name: 'React', cat: 'library', html: [/data-reactroot|react\.production|react-dom/i], scripts: [/react(?:-dom)?[.@-]/] },
  { name: 'Vue.js', cat: 'library', html: [/data-v-[a-f0-9]{8}|vue\.runtime/i], scripts: [/vue(?:\.runtime)?[.@-]/] },
  { name: 'Angular', cat: 'framework', html: [/ng-version=|ng-app/i], scripts: [/angular[.@-]/] },
  { name: 'Svelte', cat: 'framework', html: [/svelte-[a-z0-9]+/i], scripts: [/svelte[.@-]/] },
  { name: 'Express', cat: 'server', lang: 'node', headers: { 'x-powered-by': /^express/i } },
  { name: 'Koa', cat: 'server', lang: 'node', headers: { 'x-powered-by': /^koa/i } },
  { name: 'Fastify', cat: 'server', lang: 'node', headers: { 'x-powered-by': /^fastify/i } },
  { name: 'Laravel', cat: 'server', lang: 'php', cookies: [/laravel_session/i] },
  { name: 'Symfony', cat: 'server', lang: 'php', cookies: [/symfony/i] },
  { name: 'Django', cat: 'server', lang: 'python', cookies: [/csrftoken/i], html: [/csrfmiddlewaretoken/i] },
  { name: 'Flask', cat: 'server', lang: 'python', headers: { server: /werkzeug/i } },
  { name: 'FastAPI', cat: 'server', lang: 'python', html: [/swagger-ui|openapi\.json/i] },
  { name: 'Rails', cat: 'server', lang: 'ruby', cookies: [/_[a-z]+_session/i], headers: { 'x-powered-by': /rails/i } },
  { name: 'ASP.NET', cat: 'server', lang: 'dotnet', headers: { 'x-powered-by': /asp\.net/i }, cookies: [/ASP\.NET_SessionId/i] },
  { name: 'Spring', cat: 'server', lang: 'java', cookies: [/JSESSIONID/i] },
  { name: 'Tomcat', cat: 'server', lang: 'java', headers: { server: /tomcat/i } },
  { name: 'Cloudflare', cat: 'cdn', headers: { server: /cloudflare/i, 'cf-ray': /.+/ } },
  { name: 'Vercel', cat: 'hosting', headers: { 'x-vercel-id': /.+/, server: /vercel/i } },
  { name: 'Netlify', cat: 'hosting', headers: { server: /netlify/i, 'x-nf-request-id': /.+/ } },
  { name: 'AWS CloudFront', cat: 'cdn', headers: { 'x-amz-cf-id': /.+/, via: /cloudfront/i } },
  { name: 'Nginx', cat: 'server', headers: { server: /nginx/i } },
  { name: 'Apache', cat: 'server', headers: { server: /apache/i } },
  { name: 'IIS', cat: 'server', headers: { server: /microsoft-iis/i } },
  { name: 'Google Analytics', cat: 'analytics', scripts: [/google-analytics\.com|googletagmanager\.com\/gtag/i] },
  { name: 'Google Tag Manager', cat: 'analytics', scripts: [/googletagmanager\.com\/gtm/i] },
  { name: 'Facebook Pixel', cat: 'analytics', scripts: [/connect\.facebook\.net|fbevents\.js/i] },
  { name: 'Stripe', cat: 'payment', scripts: [/js\.stripe\.com/i] },
  { name: 'PayPal', cat: 'payment', scripts: [/paypal\.com\/sdk/i] },
  { name: 'Auth0', cat: 'auth', scripts: [/auth0\.com/i] },
  { name: 'Firebase', cat: 'auth', scripts: [/firebase(?:-app)?\.js/i] },
  { name: 'Tailwind CSS', cat: 'ui', html: [/tailwindcss/i] },
  { name: 'Bootstrap', cat: 'ui', html: [/bootstrap\.min\.(?:css|js)/i] },
  { name: 'jQuery', cat: 'library', scripts: [/jquery[.-]/i] },
];

function matchAny(value, patterns) { if (!value) return false; return patterns.some(p => p.test(value)); }

function fingerprint({ headers = {}, cookies = '', html = '', scriptUrls = [], meta = {} }) {
  const h = {};
  for (const [k, v] of Object.entries(headers)) h[k.toLowerCase()] = String(v).toLowerCase();
  const results = [];
  for (const sig of SIGNATURES) {
    let score = 0, evidence = [];
    if (sig.headers) for (const [k, re] of Object.entries(sig.headers)) { if (h[k] && re.test(h[k])) { score += 3; evidence.push('header:' + k); } }
    if (sig.cookies && matchAny(cookies, sig.cookies)) { score += 3; evidence.push('cookie'); }
    if (sig.html && matchAny(html, sig.html)) { score += 2; evidence.push('html'); }
    if (sig.scripts && matchAny(scriptUrls.join(' '), sig.scripts)) { score += 2; evidence.push('script'); }
    if (sig.meta && sig.meta.generator && meta.generator && sig.meta.generator.test(meta.generator)) { score += 4; evidence.push('meta'); }
    if (score > 0) results.push({ name: sig.name, category: sig.cat, language: sig.lang || null, score, evidence });
  }
  results.sort((a, b) => b.score - a.score);
  const langVotes = {};
  for (const r of results) if (r.language) langVotes[r.language] = (langVotes[r.language] || 0) + r.score;
  const backendLanguage = Object.entries(langVotes).sort((a, b) => b[1] - a[1])[0]?.[0] || 'node';
  return { technologies: results.slice(0, 20), backendLanguage, primary: results[0] ? { name: results[0].name, category: results[0].category, confidence: Math.min(1, results[0].score / 10) } : null };
}

// ============ SNAPSHOT STORAGE ============
function saveSnapshot(snapshot) {
  const now = Date.now();
  for (const [key, value] of snapshots) if (now - value.createdAt > SNAPSHOT_TTL) snapshots.delete(key);
  while (snapshots.size >= SNAPSHOT_LIMIT) snapshots.delete(snapshots.keys().next().value);
  const id = crypto.randomBytes(24).toString('hex');
  snapshots.set(id, { snapshot, createdAt: now });
  return id;
}
function getSnapshot(id) {
  const entry = snapshots.get(String(id || ''));
  if (!entry || Date.now() - entry.createdAt > SNAPSHOT_TTL) { if (entry) snapshots.delete(String(id)); return null; }
  return entry.snapshot;
}
function cleanRateMap() {
  if (rate.size < 5000) return;
  const now = Date.now();
  for (const [key, value] of rate) if (now - value.start > 120000) rate.delete(key);
}

// ============ SSRF PROTECTION ============
function private4(ip) {
  const p = ip.split('.').map(Number); if (p.length !== 4 || p.some(x => !Number.isInteger(x) || x < 0 || x > 255)) return true;
  const [a, b] = p;
  return a === 0 || a === 10 || a === 127 || a >= 224 || (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) || (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 0 || b === 2 || b === 168)) || (a === 198 && (b === 18 || b === 19 || b === 51)) || (a === 203 && b === 0 && p[2] === 113);
}
function private6(ip) {
  const x = ip.toLowerCase().split('%')[0];
  return x === '::' || x === '::1' || x.startsWith('fc') || x.startsWith('fd') || /^fe[89ab]/.test(x) || x.startsWith('ff') || x.startsWith('::ffff:');
}
async function assertPublic(url) {
  if (!['http:', 'https:'].includes(url.protocol)) throw new Error('Only public HTTP/HTTPS URLs are supported.');
  if (url.username || url.password) throw new Error('URLs containing credentials are not allowed.');
  const host = url.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!host || host === 'localhost' || host.endsWith('.localhost') || host.endsWith('.local')) throw new Error('Blocked destination: host is not public.');
  const kind = net.isIP(host);
  if (kind === 4 && private4(host)) throw new Error('Blocked destination: private/reserved IPv4 address.');
  if (kind === 6 && private6(host)) throw new Error('Blocked destination: private/reserved IPv6 address.');
  if (!kind) { const records = await dns.lookup(host, { all: true, verbatim: true }); if (!records.length || records.some(r => r.family === 4 ? private4(r.address) : private6(r.address))) throw new Error('Blocked destination: DNS resolved to a private/reserved address.'); }
}

function send(res, status, obj) { const b = JSON.stringify(obj); res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' }); res.end(b); }
function rateLimit(req, res) { cleanRateMap(); const ip = req.socket.remoteAddress || 'unknown', now = Date.now(), e = rate.get(ip) || { start: now, count: 0 }; if (now - e.start > 60000) { e.start = now; e.count = 0; } e.count++; rate.set(ip, e); if (e.count > 35) { send(res, 429, { error: 'Rate limit reached. Wait one minute and retry.' }); return true; } return false; }
async function readBody(req) { let chunks = [], size = 0; for await (const c of req) { size += c.length; if (size > MAX_BODY) throw Object.assign(new Error('Request body is too large.'), { status: 413 }); chunks.push(c); } try { return JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'); } catch { throw Object.assign(new Error('Invalid JSON request.'), { status: 400 }); } }

// ============ HTTP FETCH ============
async function fetchRemote(raw, binary = false) {
  let current = new URL(raw);
  for (let hop = 0; hop <= 4; hop++) {
    await assertPublic(current);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), TIMEOUT);
    try {
      const response = await fetch(current, { method: 'GET', redirect: 'manual', signal: controller.signal, headers: { 'User-Agent': 'MARAWAN-DUMP/12.0 (public resource snapshot)', 'Accept': 'text/html,application/javascript,text/css,image/*,font/*,*/*;q=0.7' } });
      if ([301, 302, 303, 307, 308].includes(response.status)) {
        if (hop === 4) throw new Error('Redirect limit exceeded.');
        const loc = response.headers.get('location');
        if (!loc) throw new Error('Redirect without Location header.');
        current = new URL(loc, current);
        continue;
      }
      if (!response.ok) throw Object.assign(new Error(`Remote server returned HTTP ${response.status}.`), { status: response.status });
      const len = Number(response.headers.get('content-length') || 0);
      if (len > MAX_FILE) throw new Error('Resource exceeds the 4 MB per-file limit.');
      const reader = response.body.getReader(), chunks = []; let total = 0;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > MAX_FILE) { await reader.cancel(); throw new Error('Resource exceeds the 4 MB per-file limit.'); }
        chunks.push(Buffer.from(value));
      }
      const buffer = Buffer.concat(chunks);
      return { buffer, text: binary ? undefined : buffer.toString('utf8'), status: response.status, url: current.href, type: response.headers.get('content-type') || '', headers: Object.fromEntries(response.headers.entries()) };
    } finally { clearTimeout(timer); }
  }
  throw new Error('Unable to follow redirect chain.');
}

// ============ PATH HELPERS ============
function safePart(s) { return String(s || 'file').replace(/[^a-zA-Z0-9._-]+/g, '_').replace(/^\.+/g, '').slice(0, 100) || 'file'; }
function extensionFor(type, kind = 'asset') {
  const t = String(type || '').toLowerCase().split(';')[0].trim();
  const map = { 'text/html': '.html', 'application/xhtml+xml': '.html', 'text/css': '.css', 'application/javascript': '.js', 'text/javascript': '.js', 'application/x-javascript': '.js', 'application/json': '.json', 'image/svg+xml': '.svg', 'image/png': '.png', 'image/jpeg': '.jpg', 'image/gif': '.gif', 'image/webp': '.webp', 'image/avif': '.avif', 'image/x-icon': '.ico', 'font/woff': '.woff', 'font/woff2': '.woff2', 'application/font-woff': '.woff', 'application/font-woff2': '.woff2', 'application/vnd.ms-fontobject': '.eot', 'font/ttf': '.ttf', 'font/otf': '.otf' };
  return map[t] || (kind === 'style' ? '.css' : kind === 'script' ? '.js' : '');
}
function localPath(raw, prefix = 'assets', contentType = '', kind = 'asset') {
  const u = new URL(raw);
  let pathname;
  try { pathname = decodeURIComponent(u.pathname); } catch { pathname = u.pathname; }
  let parts = pathname.split('/').filter(Boolean).map(safePart);
  if (!parts.length || u.pathname.endsWith('/')) parts.push('index');
  let filename = parts.pop();
  const ext = path.posix.extname(filename);
  const desired = extensionFor(contentType, kind);
  const known = /\.(?:html?|css|m?js|json|svg|png|jpe?g|gif|webp|avif|ico|woff2?|ttf|otf|eot|mp4|webm|mp3|ogg|pdf)$/i.test(filename);
  if (desired && (!known || (['.js', '.css', '.html'].includes(desired) && !filename.toLowerCase().endsWith(desired)))) {
    filename = (ext ? filename.slice(0, -ext.length) : filename) + desired;
  }
  parts.push(filename);
  let p = prefix + '/' + safePart(u.hostname) + '/' + parts.join('/');
  if (u.search) { const e = path.posix.extname(p), base = p.slice(0, p.length - e.length); p = base + '-' + crypto.createHash('sha1').update(u.search).digest('hex').slice(0, 8) + e; }
  return p;
}
function rel(fromFile, toFile) { return path.posix.relative(path.posix.dirname(fromFile), toFile) || path.posix.basename(toFile); }

// ============ REF COLLECTORS ============
function collectPageRefs(html, base) {
  const $ = cheerio.load(html); const refs = []; let effectiveBase = base;
  const baseHref = $('base[href]').first().attr('href');
  if (baseHref) { try { effectiveBase = new URL(baseHref, base).href; } catch {} }
  const add = (raw, kind) => { if (!raw || /^(data:|blob:|javascript:|mailto:|tel:|#)/i.test(raw)) return; try { const u = new URL(raw, effectiveBase); if (['http:', 'https:'].includes(u.protocol)) refs.push({ url: u.href, kind }); } catch {} };
  $('script[src]').each((_, e) => add($(e).attr('src'), 'script'));
  $('link[href]').each((_, e) => { const rels = String($(e).attr('rel') || '').toLowerCase(); if (/stylesheet|icon|preload|modulepreload|manifest/.test(rels)) add($(e).attr('href'), rels.includes('stylesheet') ? 'style' : 'asset'); });
  $('[src]').each((_, e) => { const tag = (e.tagName || '').toLowerCase(); if (tag !== 'script') add($(e).attr('src'), 'asset'); });
  $('[data-src],[data-lazy-src],[data-original]').each((_, e) => { for (const a of ['data-src', 'data-lazy-src', 'data-original']) add($(e).attr(a), 'asset'); });
  $('[poster]').each((_, e) => add($(e).attr('poster'), 'asset'));
  $('[href],[xlink\\:href]').each((_, e) => { const tag = (e.tagName || '').toLowerCase(); if (['use', 'image', 'feimage'].includes(tag)) add($(e).attr('href') || $(e).attr('xlink:href'), 'asset'); });
  $('img[srcset],source[srcset],[data-srcset]').each((_, e) => { const raw = $(e).attr('srcset') || $(e).attr('data-srcset') || ''; raw.split(',').forEach(v => add(v.trim().split(/\s+/)[0], 'asset')); });
  $('[style]').each((_, e) => collectCssRefs($(e).attr('style') || '', effectiveBase).forEach(u => add(u, 'asset')));
  $('style').each((_, e) => collectCssRefs($(e).html() || '', effectiveBase).forEach(u => add(u, 'asset')));
  return { refs, effectiveBase };
}
function collectCssRefs(css, base) {
  const out = []; const re = /url\(\s*(['"]?)(.*?)\1\s*\)|@import\s+(['"])(.*?)\3/gi; let m;
  while ((m = re.exec(css))) {
    const raw = m[2] || m[4]; if (!raw || /^(data:|#)/i.test(raw)) continue;
    try { const u = new URL(raw, base); if (['http:', 'https:'].includes(u.protocol)) out.push(u.href); } catch {}
  }
  return [...new Set(out)];
}
function collectModuleRefs(source, base) {
  const out = [];
  try {
    const ast = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true });
    const add = node => { if (!node || node.type !== 'Literal' || typeof node.value !== 'string') return; const spec = node.value; if (!(spec.startsWith('./') || spec.startsWith('../') || spec.startsWith('/') || /^https?:\/\//i.test(spec))) return; try { const u = new URL(spec, base); if (['http:', 'https:'].includes(u.protocol)) out.push(u.href); } catch {} };
    (function walk(n) { if (!n || typeof n !== 'object') return; if (n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') add(n.source); if (n.type === 'ImportExpression') add(n.source); for (const v of Object.values(n)) { if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object' && typeof v.type === 'string') walk(v); } })(ast);
  } catch {}
  return [...new Set(out)];
}
function rewriteModuleRefs(source, base, filePath, urlToPath) {
  const edits = [];
  try {
    const ast = acorn.parse(source, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true });
    const add = node => { if (!node || node.type !== 'Literal' || typeof node.value !== 'string') return; try { const abs = new URL(node.value, base).href; const target = urlToPath.get(abs); if (target) edits.push({ start: node.start, end: node.end, value: JSON.stringify(rel(filePath, target)) }); } catch {} };
    (function walk(n) { if (!n || typeof n !== 'object') return; if (n.type === 'ImportDeclaration' || n.type === 'ExportNamedDeclaration' || n.type === 'ExportAllDeclaration') add(n.source); if (n.type === 'ImportExpression') add(n.source); for (const v of Object.values(n)) { if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object' && typeof v.type === 'string') walk(v); } })(ast);
  } catch { return source; }
  edits.sort((a, b) => b.start - a.start);
  for (const e of edits) source = source.slice(0, e.start) + e.value + source.slice(e.end);
  return source;
}

// ============ BROWSER RENDERING ============
async function getBrowser() {
  if (BROWSER_MODE === 'off') return null;
  if (!browserPromise) {
    browserPromise = (async () => {
      try { const { chromium } = require('playwright'); return await chromium.launch({ headless: true, args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage'] }); }
      catch (e) { browserUnavailableReason = e.message; return null; }
    })();
  }
  return browserPromise;
}
async function renderPublicPage(raw) {
  const browser = await getBrowser();
  if (!browser) return null;
  await assertPublic(new URL(raw));
  const context = await browser.newContext({ ignoreHTTPSErrors: false, javaScriptEnabled: true, serviceWorkers: 'block', viewport: { width: 1440, height: 1000 } });
  const page = await context.newPage();
  const captured = new Map();
  const extras = { websockets: [] };
  page.on('websocket', ws => {
    const url = ws.url();
    const frames = [];
    ws.on('framesent', ev => frames.push({ dir: 'send', payload: ev.payload, ts: Date.now() }));
    ws.on('framereceived', ev => frames.push({ dir: 'recv', payload: ev.payload, ts: Date.now() }));
    ws.on('close', () => { if (extras.websockets.length < 20) extras.websockets.push({ url, frames: frames.slice(0, 200) }); });
  });
  page.addInitScript(() => {
    const stats = { eval: 0, Function: 0, atob: 0, fetch: 0, xhr: 0, urls: [] };
    const origEval = window.eval; window.eval = function (...a) { stats.eval++; return origEval.apply(this, a); };
    const OrigFunction = window.Function; window.Function = function (...a) { stats.Function++; return OrigFunction.apply(this, a); };
    const origAtob = window.atob; window.atob = function (s) { stats.atob++; return origAtob.call(this, s); };
    const origFetch = window.fetch; window.fetch = function (url, ...a) { stats.fetch++; if (stats.urls.length < 300) stats.urls.push(String(url).slice(0, 500)); return origFetch.call(this, url, ...a); };
    const OrigXHR = window.XMLHttpRequest; window.XMLHttpRequest = function () { const x = new OrigXHR(); const origOpen = x.open.bind(x); x.open = function (m, u, ...a) { stats.xhr++; if (stats.urls.length < 300) stats.urls.push(String(u).slice(0, 500)); return origOpen(m, u, ...a); }; return x; };
    window.__MARAWAN_STATS__ = stats;
  });
  page.setDefaultNavigationTimeout(BROWSER_PAGE_TIMEOUT);
  page.setDefaultTimeout(10000);
  await page.route('**/*', async route => {
    try {
      const u = new URL(route.request().url());
      if (['data:', 'blob:', 'about:'].includes(u.protocol)) return route.continue();
      if (!['http:', 'https:'].includes(u.protocol)) return route.abort('blockedbyclient');
      await assertPublic(u);
      return route.continue();
    } catch { return route.abort('blockedbyclient'); }
  });
  page.on('response', response => {
    try {
      const req = response.request(), type = req.resourceType(), url = response.url();
      if (!['stylesheet', 'script', 'image', 'font', 'media', 'manifest', 'fetch', 'xhr'].includes(type)) return;
      if (captured.size >= MAX_ASSETS) return;
      const task = (async () => { if (!response.ok()) return null; const headers = await response.allHeaders(); const body = await response.body(); if (!body || body.length > MAX_FILE) return null; return { url, type: headers['content-type'] || '', buffer: body, kind: type }; })().catch(() => null);
      captured.set(url, task);
    } catch {}
  });
  try {
    const response = await page.goto(raw, { waitUntil: 'domcontentloaded', timeout: BROWSER_PAGE_TIMEOUT });
    if (!response) throw new Error('Browser navigation returned no response.');
    const status = response.status();
    if (status >= 400) throw Object.assign(new Error(`Remote server returned HTTP ${status}.`), { status });
    try { await page.waitForLoadState('load', { timeout: 10000 }); } catch {}
    try { await page.waitForLoadState('networkidle', { timeout: 7000 }); } catch {}
    try { await page.waitForTimeout(1800); } catch {}
    try { await page.evaluate(async () => { const step = Math.max(500, Math.floor(innerHeight * 0.8)); for (let y = 0; y < document.body.scrollHeight; y += step) { scrollTo(0, y); await new Promise(r => setTimeout(r, 90)); } scrollTo(0, 0); }); } catch {}
    try { await page.waitForTimeout(900); } catch {}
    const html = await page.content();
    const runtimeStats = await page.evaluate(() => window.__MARAWAN_STATS__ || null).catch(() => null);
    let screenshotBuf = null;
    try { screenshotBuf = await page.screenshot({ fullPage: true, type: 'jpeg', quality: 72 }); } catch {}
    const capturedAssets = [];
    for (const task of captured.values()) { const item = await task; if (item) capturedAssets.push(item); if (capturedAssets.length >= MAX_ASSETS) break; }
    return { text: html, url: page.url(), status, type: 'text/html; charset=utf-8', title: await page.title().catch(() => ''), rendered: true, capturedAssets, headers: response.headers(), runtimeStats, websockets: extras.websockets, screenshot: screenshotBuf };
  } finally { await context.close().catch(() => {}); }
}
async function getPageSnapshot(raw) {
  if (BROWSER_MODE !== 'off') {
    try { const rendered = await renderPublicPage(raw); if (rendered) return rendered; }
    catch (e) { if (BROWSER_MODE === 'required') throw e; browserUnavailableReason = browserUnavailableReason || e.message; }
  }
  if (BROWSER_MODE === 'required') throw new Error('Browser rendering is required but Chromium could not start. Run npm run install:browser and install host OS dependencies.');
  return fetchRemote(raw);
}
function closeBrowser() { if (!browserPromise) return; browserPromise.then(b => b && b.close().catch(() => {})).catch(() => {}); }
process.once('SIGTERM', closeBrowser);
process.once('SIGINT', closeBrowser);

// ============ BUILD SNAPSHOT ============
async function buildSnapshot(raw) {
  const startedAt = Date.now();
  const start = new URL(raw); const origin = start.origin;
  const queue = [start.href], seenPages = new Set(), pages = [], resourceMap = new Map(), errors = [];
  const snapshotHeaders = {}, allScriptUrls = [], allCssUrls = [], allWebsockets = [], allRuntime = [];
  let total = 0;
  while (queue.length && pages.length < MAX_PAGES) {
    if (Date.now() - startedAt > SCAN_BUDGET) { errors.push({ url: start.href, error: 'Scan time budget reached; remaining pages were skipped.' }); break; }
    const pageUrl = queue.shift(); if (seenPages.has(pageUrl)) continue; seenPages.add(pageUrl);
    try {
      const r = await getPageSnapshot(pageUrl);
      if (!/html|xhtml/i.test(r.type) && !/^[\s]*(<!doctype html|<html)/i.test(r.text || '')) continue;
      const pageBytes = Buffer.byteLength(r.text || '');
      if (total + pageBytes > MAX_TOTAL) { errors.push({ url: pageUrl, error: 'Total snapshot size limit reached while collecting HTML pages.' }); break; }
      total += pageBytes;
      const $ = cheerio.load(r.text);
      const page = { url: r.url, html: r.text, title: r.title || $('title').first().text().trim(), rendered: !!r.rendered, screenshot: r.screenshot || null, runtimeStats: r.runtimeStats || null };
      pages.push(page);
      if (r.headers) for (const [k, v] of Object.entries(r.headers)) snapshotHeaders[k] = v;
      if (r.websockets) allWebsockets.push(...r.websockets);
      if (r.runtimeStats) allRuntime.push({ url: r.url, stats: r.runtimeStats });
      const { refs, effectiveBase } = collectPageRefs(r.text, r.url); page.effectiveBase = effectiveBase;
      $('script[src]').each((_, e) => allScriptUrls.push($(e).attr('src')));
      $('link[href]').each((_, e) => allCssUrls.push($(e).attr('href')));
      $('a[href]').each((_, e) => { try { const u = new URL($(e).attr('href'), effectiveBase); u.hash = ''; if (u.origin === origin && !seenPages.has(u.href) && queue.length + pages.length < MAX_PAGES) queue.push(u.href); } catch {} });
      for (const ref of refs) { if (!resourceMap.has(ref.url) && resourceMap.size < MAX_ASSETS) resourceMap.set(ref.url, { url: ref.url, kind: ref.kind }); }
      for (const asset of (r.capturedAssets || [])) { if (!resourceMap.has(asset.url) && resourceMap.size < MAX_ASSETS) resourceMap.set(asset.url, { url: asset.url, kind: asset.kind === 'stylesheet' ? 'style' : asset.kind === 'script' ? 'script' : 'asset', captured: asset }); }
    } catch (e) { errors.push({ url: pageUrl, error: e.message }); }
  }
  const files = new Map(), urlToPath = new Map();
  for (const [url, meta] of resourceMap) {
    if (Date.now() - startedAt > SCAN_BUDGET) { errors.push({ url, error: 'Scan time budget reached; remaining assets were skipped.' }); break; }
    try {
      const r = meta.captured ? { buffer: meta.captured.buffer, type: meta.captured.type, url: meta.captured.url, headers: {} } : await fetchRemote(url, true);
      if (total + r.buffer.length > MAX_TOTAL) { errors.push({ url, error: 'Total snapshot size limit reached.' }); continue; }
      total += r.buffer.length;
      const kind = meta.kind === 'style' ? 'style' : meta.kind === 'script' ? 'script' : 'asset';
      const p = localPath(r.url, 'assets', r.type, kind);
      files.set(p, r.buffer); urlToPath.set(url, p); urlToPath.set(r.url, p);
      meta.finalUrl = r.url; meta.path = p; meta.type = r.type;
      const isCss = kind === 'style' || /text\/css/i.test(r.type) || /\.css(?:[?#]|$)/i.test(r.url);
      if (isCss) for (const dep of collectCssRefs(r.buffer.toString('utf8'), r.url)) { if (!resourceMap.has(dep) && resourceMap.size < MAX_ASSETS) resourceMap.set(dep, { url: dep, kind: 'asset', fromCss: r.url }); }
      const isJs = kind === 'script' || /(?:javascript|ecmascript)/i.test(r.type) || /\.m?js(?:[?#]|$)/i.test(r.url);
      if (isJs) for (const dep of collectModuleRefs(r.buffer.toString('utf8'), r.url)) { if (!resourceMap.has(dep) && resourceMap.size < MAX_ASSETS) resourceMap.set(dep, { url: dep, kind: 'script', fromScript: r.url }); }
    } catch (e) { errors.push({ url, error: e.message }); }
  }
  const pagePathMap = new Map();
  pages.forEach((p, i) => { const u = new URL(p.url); const slug = safePart(u.pathname.split('/').filter(Boolean).pop() || 'page'); pagePathMap.set(p.url, i === 0 ? 'index.html' : `pages/${String(i + 1).padStart(2, '0')}-${slug}.html`); });
  const rewriteCss = (css, base, cssPath) => css.replace(/url\(\s*(['"]?)(.*?)\1\s*\)|@import\s+(['"])(.*?)\3/gi, (whole, q, a, q2, b) => { const raw = a || b; if (!raw || /^(data:|#)/i.test(raw)) return whole; try { const abs = new URL(raw, base).href, target = urlToPath.get(abs); if (!target) return whole; const replacement = rel(cssPath, target); return a !== undefined ? `url("${replacement}")` : `@import "${replacement}"`; } catch { return whole; } });
  for (const [p, b] of [...files]) {
    const meta = [...resourceMap.values()].find(x => x.path === p); if (!meta) continue;
    const isCss = meta.kind === 'style' || /text\/css/i.test(meta.type || '') || /\.css$/i.test(p);
    const isJs = meta.kind === 'script' || /(?:javascript|ecmascript)/i.test(meta.type || '') || /\.m?js$/i.test(p);
    if (isCss) files.set(p, Buffer.from(rewriteCss(b.toString('utf8'), meta.finalUrl || meta.url, p)));
    else if (isJs) files.set(p, Buffer.from(rewriteModuleRefs(b.toString('utf8'), meta.finalUrl || meta.url, p, urlToPath)));
  }
  pages.forEach((page, i) => {
    const filePath = pagePathMap.get(page.url); const $ = cheerio.load(page.html, { decodeEntities: false });
    const effectiveBase = page.effectiveBase || page.url;
    const rewriteAttr = (el, attr) => { const raw = $(el).attr(attr); if (!raw || /^(data:|blob:|javascript:|mailto:|tel:|#)/i.test(raw)) return; try { const abs = new URL(raw, effectiveBase).href; const target = urlToPath.get(abs); if (target) { $(el).attr(attr, rel(filePath, target)); $(el).removeAttr('integrity'); } } catch {} };
    $('base').remove();
    $('script[src],img[src],source[src],video[src],audio[src],input[src],iframe[src],embed[src],track[src],link[href],object[data]').each((_, el) => { const tag = (el.tagName || '').toLowerCase(); rewriteAttr(el, tag === 'link' ? 'href' : tag === 'object' ? 'data' : 'src'); });
    $('[poster]').each((_, el) => rewriteAttr(el, 'poster'));
    $('[data-src],[data-lazy-src],[data-original]').each((_, el) => { for (const attr of ['data-src', 'data-lazy-src', 'data-original']) rewriteAttr(el, attr); });
    $('img[srcset],source[srcset],[data-srcset]').each((_, el) => { const attr = $(el).attr('srcset') !== undefined ? 'srcset' : 'data-srcset'; const raw = $(el).attr(attr); if (!raw) return; const next = raw.split(',').map(part => { const bits = part.trim().split(/\s+/); try { const target = urlToPath.get(new URL(bits[0], effectiveBase).href); if (target) bits[0] = rel(filePath, target); } catch {} return bits.join(' '); }).join(', '); $(el).attr(attr, next); });
    $('[style]').each((_, el) => $(el).attr('style', rewriteCss($(el).attr('style') || '', effectiveBase, filePath)));
    $('style').each((_, el) => $(el).html(rewriteCss($(el).html() || '', effectiveBase, filePath)));
    $('a[href]').each((_, el) => { try { const abs = new URL($(el).attr('href'), effectiveBase); abs.hash = ''; const target = pagePathMap.get(abs.href); if (target) $(el).attr('href', rel(filePath, target)); } catch {} });
    const html = '<!DOCTYPE html>\n' + $.html(); files.set(filePath, Buffer.from(html));
    page.localPath = filePath; page.outputBytes = Buffer.byteLength(html);
  });
  const fp = fingerprint({ headers: snapshotHeaders, cookies: snapshotHeaders['set-cookie'] || '', html: pages[0]?.html || '', scriptUrls: allScriptUrls, meta: { generator: (() => { const $ = cheerio.load(pages[0]?.html || ''); return $('meta[name="generator"]').attr('content') || ''; })() } });
  return { pages, files, errors, resourceCount: resourceMap.size, totalBytes: total, assetCount: [...resourceMap.values()].filter(x => x.path).length, browserRendered: pages.some(p => p.rendered), backendLanguage: fp.backendLanguage, fingerprint: fp, websockets: allWebsockets, runtime: allRuntime, headers: snapshotHeaders };
}

// ============ ANALYZER ============
function staticDecode(source) {
  let out = String(source), notes = [];
  const apply = (name, fn) => { const before = out; try { out = fn(out); if (out !== before) notes.push(name); } catch {} };
  apply('Unicode escapes', x => x.replace(/\\u\{([\da-f]+)\}|\\u([\da-f]{4})/gi, (m, a, b) => { const n = parseInt(a || b, 16); return n <= 0x10ffff ? String.fromCodePoint(n) : m; }));
  apply('Hex escapes', x => x.replace(/\\x([\da-f]{2})/gi, (_, h) => String.fromCharCode(parseInt(h, 16))));
  apply('HTML entities', x => x.replace(/&(#x[\da-f]+|#\d+|amp|lt|gt|quot|apos|nbsp);/gi, (m, a) => { if (a[0] === '#') { const n = a[1].toLowerCase() === 'x' ? parseInt(a.slice(2), 16) : parseInt(a.slice(1), 10); return Number.isFinite(n) && n <= 0x10ffff ? String.fromCodePoint(n) : m; } return ({ amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: ' ' })[a.toLowerCase()] || m; }));
  apply('String.fromCharCode', x => x.replace(/String\.fromCharCode\((\s*\d+(?:\s*,\s*\d+){1,300}\s*)\)/g, (m, n) => { const a = n.split(',').map(v => Number(v.trim())); return a.every(v => v >= 0 && v <= 65535) ? JSON.stringify(String.fromCharCode(...a)) : m; }));
  apply('Base64 literals', x => x.replace(/atob\(\s*(['"])([A-Za-z0-9+/]{16,}={0,2})\1\s*\)/g, (m, q, b) => { try { const d = Buffer.from(b, 'base64').toString('utf8'); return d && /[\x20-\x7e\n\r\t]/.test(d) ? JSON.stringify(d) : m; } catch { return m; } }));
  return { text: out, notes };
}
function detect(s) {
  if (/<!doctype html|<html[\s>]/i.test(s)) return 'html';
  if (/^\s*[\[{]/.test(s)) { try { JSON.parse(s); return 'json'; } catch {} }
  if (/@media|@import|\{[^{}]*:[^{};]+;?\s*\}/.test(s) && !/<\w/.test(s)) return 'css';
  if (/\blocal\s+\w+\s*=|\bthen\b[\s\S]*\bend\b/.test(s)) return 'lua';
  if (/\b(const|let|var|function|import|export)\b/.test(s)) return 'javascript';
  return 'text';
}
async function analyze({ source = '', type = 'auto', decode = true }) {
  source = String(source); if (source.length > 2_000_000) throw Object.assign(new Error('Source is larger than 2 MB.'), { status: 413 });
  const t = type === 'auto' ? detect(source) : type.toLowerCase();
  const findings = []; let formatted = null;
  const decoded = decode === false ? { text: source, notes: [] } : staticDecode(source);
  const analysisSource = decoded.text;
  if (['js', 'javascript'].includes(t)) {
    try {
      let ast; try { ast = acorn.parse(analysisSource, { ecmaVersion: 'latest', sourceType: 'module', allowHashBang: true }); } catch { ast = acorn.parse(analysisSource, { ecmaVersion: 'latest', sourceType: 'script', allowHashBang: true }); }
      let functions = 0, calls = 0, imports = 0, strings = 0;
      (function walk(n) { if (!n || typeof n !== 'object') return; if (/Function/.test(n.type)) functions++; if (n.type === 'CallExpression') calls++; if (n.type === 'ImportDeclaration' || (n.type === 'ExportNamedDeclaration' && n.source)) imports++; if (n.type === 'Literal' && typeof n.value === 'string') strings++; for (const v of Object.values(n)) { if (Array.isArray(v)) v.forEach(walk); else if (v && typeof v === 'object' && typeof v.type === 'string') walk(v); } })(ast);
      findings.push({ engine: 'Acorn AST', ok: true, message: `Valid JavaScript. ${functions} functions, ${calls} calls, ${imports} imports, ${strings} strings.` });
    } catch (e) { findings.push({ engine: 'Acorn AST', ok: false, message: `Line ${e.loc?.line || '?'}: ${e.message}` }); }
    try { formatted = await prettier.format(analysisSource, { parser: 'babel', semi: true, singleQuote: true }); } catch (e) { findings.push({ engine: 'Prettier', ok: false, message: e.message }); }
  } else if (t === 'css') {
    try { const root = postcss.parse(analysisSource); let rules = 0, declarations = 0; root.walkRules(() => rules++); root.walkDecls(() => declarations++); findings.push({ engine: 'PostCSS', ok: true, message: `${rules} rules, ${declarations} declarations.` }); } catch (e) { findings.push({ engine: 'PostCSS', ok: false, message: `Line ${e.line || '?'}: ${e.reason || e.message}` }); }
    try { formatted = await prettier.format(analysisSource, { parser: 'css' }); } catch (e) { findings.push({ engine: 'Prettier', ok: false, message: e.message }); }
  } else if (t === 'html') {
    const $ = cheerio.load(analysisSource); const missingAlt = $('img:not([alt])').length;
    findings.push({ engine: 'Cheerio', ok: true, message: `${$('*').length} elements, ${$('script').length} scripts, ${$('link[rel~="stylesheet"]').length} stylesheets.` });
    findings.push({ engine: 'SEO', ok: !!$('title').text().trim() && !missingAlt, message: `Title: ${$('title').text().trim() ? 'present' : 'missing'}; description: ${$('meta[name="description"]').attr('content') ? 'present' : 'missing'}; images missing alt: ${missingAlt}.` });
    try { formatted = await prettier.format(analysisSource, { parser: 'html' }); } catch (e) { findings.push({ engine: 'Prettier', ok: false, message: e.message }); }
  } else if (t === 'json') {
    try { JSON.parse(analysisSource); findings.push({ engine: 'JSON.parse', ok: true, message: 'Valid JSON.' }); formatted = await prettier.format(analysisSource, { parser: 'json' }); } catch (e) { findings.push({ engine: 'JSON.parse', ok: false, message: e.message }); }
  } else if (t === 'lua' || t === 'luau') {
    try { const ast = luaparse.parse(analysisSource, { luaVersion: '5.3', comments: true, scope: true }); findings.push({ engine: 'Lua parser', ok: true, message: `${ast.body.length} top-level statements.` }); } catch (e) { findings.push({ engine: 'Lua parser', ok: false, message: e.message }); }
  } else {
    findings.push({ engine: 'Type detector', ok: true, message: `Detected ${t}. Transforms: ${decoded.notes.join(', ') || 'none'}.` });
  }
  return { type: t, findings, formatted, decoded: decoded.text, transforms: decoded.notes, disclaimer: 'Static analysis only. No code execution.' };
}

// ============ BACKEND GENERATOR ============
function generateBackendScaffold(lang) {
  const readme = (name, run) => `MARAWAN GENERATED BACKEND (${name})

Runnable starter API matching the detected language of the scanned website.
This is NOT the original backend of the target site.

REQUIREMENTS: ${run.requirements}
SETUP:
${run.setup}
ENV: PORT=3001, API_KEY=<long-random-secret>
START: ${run.start}

ENDPOINTS:
  GET    /api/health
  GET    /api/info
  GET    /api/data/:collection
  POST   /api/data/:collection      (Bearer API_KEY)
  PATCH  /api/data/:collection/:id  (Bearer API_KEY)
  DELETE /api/data/:collection/:id  (Bearer API_KEY)
`;
  if (lang === 'php') {
    return {
      'README.txt': readme('PHP', { requirements: 'PHP 8.1+', setup: '  cp .env.example .env', start: 'php -S 0.0.0.0:3001 router.php' }),
      '.env.example': 'PORT=3001\nAPI_KEY=replace-with-a-long-random-secret\n',
      '.gitignore': '.env\ndata/store.json\n',
      'data/.gitkeep': '',
      'router.php': `<?php
declare(strict_types=1);
$API_KEY = getenv('API_KEY') ?: '';
$DB_DIR = __DIR__ . '/data';
$DB_FILE = $DB_DIR . '/store.json';
function send_json(int $code, $data): void { http_response_code($code); header('Content-Type: application/json; charset=utf-8'); header('Cache-Control: no-store'); echo json_encode($data, JSON_UNESCAPED_UNICODE); exit; }
function load_store(string $file): array { if (!is_file($file)) return []; $j = json_decode(file_get_contents($file) ?: '{}', true); return is_array($j) ? $j : []; }
function save_store(string $file, string $dir, array $store): void { if (!is_dir($dir)) mkdir($dir, 0777, true); file_put_contents($file . '.tmp', json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE)); rename($file . '.tmp', $file); }
function authorized(string $key): bool { $h = $_SERVER['HTTP_AUTHORIZATION'] ?? ''; return str_starts_with($h, 'Bearer ') && hash_equals($key, substr($h, 7)); }
function read_json_body(): array { $j = json_decode(file_get_contents('php://input') ?: '{}', true); if (!is_array($j)) send_json(400, ['error' => 'Send a valid JSON object.']); return $j; }
$method = $_SERVER['REQUEST_METHOD']; $path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/'; $store = load_store($DB_FILE);
if ($method === 'GET' && $path === '/api/health') send_json(200, ['ok' => true, 'service' => 'MARAWAN PHP backend', 'time' => date('c')]);
if ($method === 'GET' && $path === '/api/info') send_json(200, ['name' => 'MARAWAN API (PHP)', 'version' => '12.0.0']);
if (preg_match('#^/api/data/([a-zA-Z][a-zA-Z0-9_-]{0,39})(?:/([a-f0-9-]{36}))?$#i', $path, $m)) {
  $col = $m[1]; $id = $m[2] ?? null; $store[$col] = $store[$col] ?? [];
  if ($method === 'GET' && !$id) send_json(200, ['collection' => $col, 'count' => count($store[$col]), 'items' => array_slice(array_reverse($store[$col]), 0, 50)]);
  if (!in_array($method, ['POST','PATCH','DELETE'], true)) send_json(405, ['error' => 'Method not allowed']);
  if (!authorized($API_KEY)) send_json(401, ['error' => 'Write access requires Authorization: Bearer <API_KEY>.']);
  if ($method === 'POST' && !$id) { $data = read_json_body(); $item = array_merge(['id' => bin2hex(random_bytes(16)), 'createdAt' => date('c'), 'updatedAt' => date('c')], $data); $store[$col][] = $item; save_store($DB_FILE, $DB_DIR, $store); send_json(201, ['ok' => true, 'item' => $item]); }
  $index = null; foreach ($store[$col] as $i => $row) if (($row['id'] ?? null) === $id) { $index = $i; break; }
  if ($index === null) send_json(404, ['error' => 'Record not found']);
  if ($method === 'DELETE') { array_splice($store[$col], $index, 1); save_store($DB_FILE, $DB_DIR, $store); send_json(200, ['ok' => true, 'deleted' => $id]); }
  $patch = read_json_body(); unset($patch['id'], $patch['createdAt']); $store[$col][$index] = array_merge($store[$col][$index], $patch, ['updatedAt' => date('c')]); save_store($DB_FILE, $DB_DIR, $store); send_json(200, ['ok' => true, 'item' => $store[$col][$index]]);
}
send_json(404, ['error' => 'Route not found']);
`,
    };
  }
  if (lang === 'python') {
    return {
      'README.txt': readme('Python', { requirements: 'Python 3.10+ (stdlib only)', setup: '  cp .env.example .env', start: 'python3 server.py' }),
      '.env.example': 'PORT=3001\nAPI_KEY=replace-with-a-long-random-secret\n',
      '.gitignore': '.env\ndata/store.json\n',
      'data/.gitkeep': '',
      'server.py': `import json, os, re, secrets, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
PORT = int(os.environ.get('PORT', '3001')); API_KEY = os.environ.get('API_KEY', '')
DB_DIR = Path(__file__).parent / 'data'; DB_FILE = DB_DIR / 'store.json'; STORE = {}
def load_store():
    global STORE
    if DB_FILE.exists():
        try: STORE = json.loads(DB_FILE.read_text('utf-8') or '{}')
        except Exception: STORE = {}
def save_store():
    DB_DIR.mkdir(parents=True, exist_ok=True); tmp = DB_FILE.with_suffix('.tmp'); tmp.write_text(json.dumps(STORE, ensure_ascii=False, indent=2), 'utf-8'); tmp.replace(DB_FILE)
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def _send(self, code, data):
        b = json.dumps(data, ensure_ascii=False).encode(); self.send_response(code); self.send_header('Content-Type', 'application/json; charset=utf-8'); self.send_header('Content-Length', str(len(b))); self.end_headers(); self.wfile.write(b)
    def _auth(self):
        h = self.headers.get('Authorization', ''); return h.startswith('Bearer ') and h[7:] == API_KEY
    def _body(self):
        n = int(self.headers.get('Content-Length', '0') or 0)
        try: return json.loads(self.rfile.read(n).decode() or '{}')
        except Exception: self._send(400, {'error': 'Send a valid JSON object.'}); return None
    def do_GET(self):
        if self.path == '/api/health': return self._send(200, {'ok': True, 'service': 'MARAWAN Python backend', 'time': time.strftime('%Y-%m-%dT%H:%M:%SZ')})
        if self.path == '/api/info': return self._send(200, {'name': 'MARAWAN API (Python)', 'version': '12.0.0'})
        m = re.match(r'^/api/data/([a-zA-Z][a-zA-Z0-9_-]{0,39})$', self.path)
        if m: col = m.group(1); STORE.setdefault(col, []); return self._send(200, {'collection': col, 'count': len(STORE[col]), 'items': list(reversed(STORE[col]))[:50]})
        self._send(404, {'error': 'Route not found'})
    def do_POST(self):
        if not self._auth(): return self._send(401, {'error': 'Write access requires Authorization: Bearer <API_KEY>.'})
        m = re.match(r'^/api/data/([a-zA-Z][a-zA-Z0-9_-]{0,39})$', self.path)
        if m:
            col = m.group(1); data = self._body()
            if data is None: return
            item = {**data, 'id': secrets.token_hex(16), 'createdAt': time.strftime('%Y-%m-%dT%H:%M:%SZ'), 'updatedAt': time.strftime('%Y-%m-%dT%H:%M:%SZ')}
            STORE.setdefault(col, []).append(item); save_store(); return self._send(201, {'ok': True, 'item': item})
        self._send(404, {'error': 'Route not found'})
    def do_PATCH(self):
        if not self._auth(): return self._send(401, {'error': 'Write access requires Authorization: Bearer <API_KEY>.'})
        m = re.match(r'^/api/data/([a-zA-Z][a-zA-Z0-9_-]{0,39})/([a-f0-9]{32})$', self.path)
        if m:
            col, iid = m.groups(); data = self._body()
            if data is None: return
            for row in STORE.get(col, []):
                if row.get('id') == iid: row.update(data); row['updatedAt'] = time.strftime('%Y-%m-%dT%H:%M:%SZ'); save_store(); return self._send(200, {'ok': True, 'item': row})
            return self._send(404, {'error': 'Record not found'})
        self._send(404, {'error': 'Route not found'})
    def do_DELETE(self):
        if not self._auth(): return self._send(401, {'error': 'Write access requires Authorization: Bearer <API_KEY>.'})
        m = re.match(r'^/api/data/([a-zA-Z][a-zA-Z0-9_-]{0,39})/([a-f0-9]{32})$', self.path)
        if m: col, iid = m.groups(); STORE[col] = [r for r in STORE.get(col, []) if r.get('id') != iid]; save_store(); return self._send(200, {'ok': True, 'deleted': iid})
        self._send(404, {'error': 'Route not found'})
if __name__ == '__main__':
    load_store(); print('MARAWAN Python backend on :' + str(PORT)); ThreadingHTTPServer(('0.0.0.0', PORT), H).serve_forever()
`,
    };
  }
  return {
    'README.txt': readme('Node.js', { requirements: 'Node.js 20+', setup: '  cp .env.example .env', start: 'node server.js' }),
    'package.json': JSON.stringify({ name: 'marawan-generated-backend', version: '12.0.0', private: true, scripts: { start: 'node server.js' }, engines: { node: '>=20' } }, null, 2),
    '.env.example': 'PORT=3001\nAPI_KEY=replace-with-a-long-random-secret\n',
    '.gitignore': '.env\ndata/store.json\n',
    'data/.gitkeep': '',
    'server.js': `'use strict';
const http = require('node:http'), fs = require('node:fs/promises'), path = require('node:path'), crypto = require('node:crypto');
const PORT = Number(process.env.PORT || 3001), API_KEY = process.env.API_KEY || '';
const DB_DIR = path.join(__dirname, 'data'), DB_FILE = path.join(DB_DIR, 'store.json');
let store = {};
const send = (res, code, data) => { const b = JSON.stringify(data); res.writeHead(code, { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', 'content-length': Buffer.byteLength(b) }); res.end(b); };
async function persist() { await fs.mkdir(DB_DIR, { recursive: true }); const tmp = DB_FILE + '.tmp'; await fs.writeFile(tmp, JSON.stringify(store, null, 2)); await fs.rename(tmp, DB_FILE); }
async function body(req) { let n = 0, chunks = []; for await (const c of req) { n += c.length; if (n > 1024 * 1024) throw Object.assign(new Error('Body too large'), { status: 413 }); chunks.push(c); } if (!n) return {}; try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { throw Object.assign(new Error('Invalid JSON'), { status: 400 }); } }
function authorized(req) { const h = req.headers.authorization || ''; if (!h.startsWith('Bearer ') || !API_KEY) return false; const s = Buffer.from(h.slice(7)), e = Buffer.from(API_KEY); return s.length === e.length && crypto.timingSafeEqual(s, e); }
http.createServer(async (req, res) => {
  try {
    const u = new URL(req.url, 'http://localhost');
    if (req.method === 'GET' && u.pathname === '/api/health') return send(res, 200, { ok: true, service: 'MARAWAN Node backend', time: new Date().toISOString() });
    if (req.method === 'GET' && u.pathname === '/api/info') return send(res, 200, { name: 'MARAWAN API (Node)', version: '12.0.0' });
    const m = u.pathname.match(/^\\/api\\/data\\/([a-zA-Z][a-zA-Z0-9_-]{0,39})(?:\\/([a-f0-9-]{36}))?$/i);
    if (!m) return send(res, 404, { error: 'Route not found' });
    const col = m[1], id = m[2]; store[col] ||= [];
    if (req.method === 'GET' && !id) return send(res, 200, { collection: col, count: store[col].length, items: store[col].slice(-50).reverse() });
    if (!['POST','PATCH','DELETE'].includes(req.method)) return send(res, 405, { error: 'Method not allowed' });
    if (!authorized(req)) return send(res, 401, { error: 'Write access requires Authorization: Bearer <API_KEY>.' });
    if (req.method === 'POST' && !id) { const data = await body(req); const item = { id: crypto.randomUUID(), ...data, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }; store[col].push(item); await persist(); return send(res, 201, { ok: true, item }); }
    const idx = store[col].findIndex(x => x.id === id); if (idx < 0) return send(res, 404, { error: 'Record not found' });
    if (req.method === 'DELETE') { store[col].splice(idx, 1); await persist(); return send(res, 200, { ok: true, deleted: id }); }
    const patch = await body(req); store[col][idx] = { ...store[col][idx], ...patch, updatedAt: new Date().toISOString() }; await persist(); return send(res, 200, { ok: true, item: store[col][idx] });
  } catch (e) { console.error(e); send(res, e.status || 500, { error: e.status ? e.message : 'Internal server error' }); }
}).listen(PORT, '0.0.0.0', () => console.log('MARAWAN Node backend on :' + PORT));
`,
  };
}

// ============ ROUTES ============
async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  if (req.method === 'GET' && url.pathname === '/api/health') {
    const browser = BROWSER_MODE === 'off' ? null : await getBrowser();
    return send(res, 200, { ok: true, service: 'MARAWAN APP', version: '12.0.0', node: process.version,
      limits: { pages: MAX_PAGES, assets: MAX_ASSETS, fileBytes: MAX_FILE, totalBytes: MAX_TOTAL },
      engines: ['Cheerio', 'Acorn', 'PostCSS', 'Prettier', 'Lua parser', 'Fingerprint', 'WebSocket capture', 'Static decode', ...(browser ? ['Playwright Chromium'] : [])],
      browserRendering: !!browser, browserMode: BROWSER_MODE, browserUnavailableReason });
  }
  if (req.method === 'POST' && url.pathname === '/api/analyze') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    return send(res, 200, await analyze(body));
  }
  if (req.method === 'POST' && url.pathname === '/api/scan') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    if (typeof body.url !== 'string' || body.url.length > 2048) return send(res, 400, { error: 'Enter a valid website URL (max 2048 chars).' });
    let target;
    try { target = new URL(body.url.includes('://') ? body.url : 'https://' + body.url); }
    catch { return send(res, 400, { error: 'Invalid website URL.' }); }
    if (!['http:', 'https:'].includes(target.protocol)) return send(res, 400, { error: 'Only HTTP/HTTPS supported.' });
    if (activeScans >= MAX_CONCURRENT_SCANS) return send(res, 429, { error: 'Scanner busy. Retry in a minute.' });
    activeScans++;
    let snap;
    try { snap = await buildSnapshot(target.href); } finally { activeScans--; }
    if (!snap.pages.length) return send(res, 502, { error: 'No public HTML page retrieved.', details: snap.errors.slice(0, 20) });
    const main = snap.pages[0];
    const htmlAnalysis = await analyze({ source: main.html, type: 'html' });
    const snapshotId = saveSnapshot(snap);
    return send(res, 200, { ok: true, snapshotId, target: main.url, title: main.title,
      backendLanguage: snap.backendLanguage, fingerprint: snap.fingerprint,
      pages: snap.pages.map(p => ({ url: p.url, title: p.title, path: p.localPath, rendered: !!p.rendered })),
      browserRendered: !!snap.browserRendered, assets: snap.assetCount, bytes: snap.totalBytes, files: snap.files.size,
      errors: snap.errors, findings: htmlAnalysis.findings,
      websockets: snap.websockets?.length || 0, runtime: snap.runtime?.length || 0,
      limits: { pages: MAX_PAGES, assets: MAX_ASSETS, fileBytes: MAX_FILE, totalBytes: MAX_TOTAL },
      notes: [
        'Snapshot includes publicly accessible client-side resources only.',
        'Server-side code, databases, authenticated content and runtime-only data are not downloadable.',
        snap.browserRendered ? 'Chromium rendered the collected pages.' : 'HTTP fallback used.' + (browserUnavailableReason ? ' Reason: ' + browserUnavailableReason : ''),
        'Technologies: ' + ((snap.fingerprint?.technologies || []).slice(0, 6).map(t => t.name).join(', ') || 'none'),
        'Backend scaffold language: ' + snap.backendLanguage,
      ] });
  }
  if (req.method === 'POST' && url.pathname === '/api/export') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    const snap = getSnapshot(body.snapshotId);
    if (!snap) return send(res, 410, { error: 'Scan expired or unavailable. Re-scan and export within 15 minutes.' });
    const zip = new JSZip();
    for (const [name, data] of snap.files) zip.file(name, data);
    for (let i = 0; i < snap.pages.length; i++) {
      const p = snap.pages[i];
      if (p.screenshot) zip.file(`screenshots/${String(i + 1).padStart(2, '0')}-${safePart(new URL(p.url).hostname)}.jpg`, p.screenshot);
    }
    if (snap.websockets?.length) zip.file('captures/websockets.json', JSON.stringify(snap.websockets, null, 2));
    if (snap.runtime?.length) zip.file('captures/runtime.json', JSON.stringify(snap.runtime, null, 2));
    zip.file('manifest.json', JSON.stringify({ target: snap.pages[0].url, createdAt: new Date().toISOString(), pages: snap.pages.map(p => ({ url: p.url, path: p.localPath, title: p.title })), assets: snap.assetCount, bytes: snap.totalBytes, files: snap.files.size, backendLanguage: snap.backendLanguage, fingerprint: snap.fingerprint, errors: snap.errors }, null, 2));
    zip.file('vercel.json', JSON.stringify({ version: 2, builds: [{ src: 'server.js', use: '@vercel/node' }], routes: [{ src: '/api/(.*)', dest: 'server.js' }, { src: '/(.*)', dest: 'server.js' }], env: { BROWSER_RENDERING: 'off' }, functions: { 'server.js': { maxDuration: 60, memory: 1024 } } }, null, 2));
    const lang = snap.backendLanguage || 'node';
    const backendFiles = generateBackendScaffold(lang);
    for (const [name, content] of Object.entries(backendFiles)) zip.file('backend/' + name, content);
    zip.file('MARAWAN-REPORT.json', JSON.stringify({ tool: 'MARAWAN APP', version: '12.0.0', target: snap.pages[0].url, createdAt: new Date().toISOString(), pages: snap.pages.map(p => ({ url: p.url, path: p.localPath, title: p.title, rendered: !!p.rendered })), browserRendered: !!snap.browserRendered, assetCount: snap.assetCount, totalBytes: snap.totalBytes, fileCount: snap.files.size, backendLanguage: snap.backendLanguage, fingerprint: snap.fingerprint, errors: snap.errors, limitations: ['Public client-side snapshot only.', 'No private server code, database, or authenticated content.', 'A separate starter backend scaffold is included; not the target backend.'] }, null, 2));
    const buffer = await zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 6 } });
    res.writeHead(200, { 'Content-Type': 'application/zip', 'Content-Disposition': 'attachment; filename="marawan-website-snapshot.zip"', 'Content-Length': buffer.length, 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' });
    return res.end(buffer);
  }
  if (req.method === 'GET') {
    let pathname;
    try { pathname = decodeURIComponent(url.pathname); } catch { res.writeHead(400); return res.end('Bad request'); }
    let target;
    if (pathname === '/' || pathname === '/index.html') target = path.join(ROOT, 'index.html');
    else { res.writeHead(404); return res.end('Not found'); }
    return fs.readFile(target, (err, data) => {
      if (err) { res.writeHead(404, { 'Cache-Control': 'no-store' }); return res.end('Not found'); }
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8', 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'strict-origin-when-cross-origin', 'X-Frame-Options': 'SAMEORIGIN', 'Cache-Control': 'no-cache' });
      res.end(data);
    });
  }
  res.writeHead(405, { 'Allow': 'GET, POST' }); res.end('Method not allowed');
}
const server = http.createServer((req, res) => { route(req, res).catch(e => { console.error('[MARAWAN]', e); if (!res.headersSent) send(res, e.status || 500, { error: e.name === 'AbortError' ? 'Remote request timed out.' : (e.status && e.status < 500 ? e.message : 'Server error.') }); else res.destroy(); }); });
server.listen(PORT, '0.0.0.0', () => console.log(`MARAWAN DUMP v12 listening on ${PORT}`));
