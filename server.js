async function route(req, res) {
  const url = new URL(req.url, 'http://localhost');
  const pathname = decodeURIComponent(url.pathname);

  // ===== API =====
  if (req.method === 'GET' && pathname === '/api/health') {
    const browser = BROWSER_MODE === 'off' ? null : await getBrowser();
    return send(res, 200, {
      ok: true, service: 'MARAWAN APP', version: '12.1.0', node: process.version,
      limits: { pages: MAX_PAGES, assets: MAX_ASSETS, fileBytes: MAX_FILE, totalBytes: MAX_TOTAL },
      engines: ['Cheerio', 'Acorn', 'PostCSS', 'Prettier', 'Lua parser', 'Fingerprint', 'WebSocket capture', 'Static decode', ...(browser ? ['Playwright Chromium'] : [])],
      browserRendering: !!browser, browserMode: BROWSER_MODE, browserUnavailableReason,
    });
  }

  if (req.method === 'POST' && pathname === '/api/analyze') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    return send(res, 200, await analyze(body));
  }

  if (req.method === 'POST' && pathname === '/api/scan') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    if (typeof body.url !== 'string' || body.url.length > 2048)
      return send(res, 400, { error: 'Enter a valid website URL (max 2048 chars).' });
    let target;
    try { target = new URL(body.url.includes('://') ? body.url : 'https://' + body.url); }
    catch { return send(res, 400, { error: 'Invalid website URL.' }); }
    if (!['http:', 'https:'].includes(target.protocol))
      return send(res, 400, { error: 'Only HTTP/HTTPS supported.' });
    if (activeScans >= MAX_CONCURRENT_SCANS)
      return send(res, 429, { error: 'Scanner busy. Retry in a minute.' });
    activeScans++;
    let snap;
    try { snap = await buildSnapshot(target.href); } finally { activeScans--; }
    if (!snap.pages.length)
      return send(res, 502, { error: 'No public HTML page retrieved.', details: snap.errors.slice(0, 20) });
    const main = snap.pages[0];
    const htmlAnalysis = await analyze({ source: main.html, type: 'html' });
    const snapshotId = saveSnapshot(snap);
    return send(res, 200, {
      ok: true, snapshotId, target: main.url, title: main.title,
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
      ],
    });
  }

  if (req.method === 'POST' && pathname === '/api/export') {
    if (rateLimit(req, res)) return;
    const body = await readBody(req);
    const snap = getSnapshot(body.snapshotId);
    if (!snap) return send(res, 410, { error: 'Scan expired or unavailable. Re-scan and
