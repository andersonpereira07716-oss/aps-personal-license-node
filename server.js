const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 8000;
const API_KEY = process.env.LICENSE_API_KEY || 'chave-teste-local';
const SECRET = process.env.LICENSE_MASTER_SECRET || 'segredo-mestre-local';
const TRIAL_DAYS = 5;
const ALLOWED_ORIGIN = process.env.ALLOWED_ORIGIN || '*';
const DB_FILE = path.join(__dirname, 'licenses.json');

const SURGE_ORIGINS = new Set([
  'https://aps-escala-hub.surge.sh',
  'https://aps-valor-hora-pro.surge.sh',
  'https://aps-fluxo-autopix.surge.sh',
  'https://aps-vitrine-24h.surge.sh',
  'https://aps-microsaas-kit.surge.sh',
  'https://aps-playbook-engine.surge.sh',
  'https://aps-personal-flow.surge.sh'
]);

let db = new Map();
try {
  if (fs.existsSync(DB_FILE)) {
    const raw = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    db = new Map(Object.entries(raw));
  }
} catch {
  db = new Map();
}

function saveDb() {
  try {
    fs.writeFileSync(DB_FILE, JSON.stringify(Object.fromEntries(db), null, 2), 'utf8');
  } catch {}
}

function makeKey(email) {
  const h = crypto
    .createHmac('sha256', SECRET)
    .update(String(email).trim().toLowerCase())
    .digest('hex')
    .slice(0, 12)
    .toUpperCase();
  return `APS-${h.slice(0, 4)}-${h.slice(4, 8)}-${h.slice(8, 12)}`;
}

function send(res, code, data, reqOrigin = '') {
  const origin = SURGE_ORIGINS.has(reqOrigin) ? reqOrigin : ALLOWED_ORIGIN;
  res.writeHead(code, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': origin,
    'Vary': 'Origin',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers': 'Content-Type, X-API-Key'
  });
  res.end(JSON.stringify(data));
}

const server = http.createServer((req, res) => {
  const reqOrigin = String(req.headers.origin || '');
  if (req.method === 'OPTIONS') return send(res, 204, {}, reqOrigin);
  if (req.url === '/healthz' || req.url === '/health') {
    return send(res, 200, { ok: true }, reqOrigin);
  }

  if (req.headers['x-api-key'] !== API_KEY) {
    return send(res, 401, { detail: 'X-API-Key invalida' }, reqOrigin);
  }

  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    let data = {};
    try { data = JSON.parse(body || '{}'); } catch {
      return send(res, 400, { detail: 'JSON invalido' }, reqOrigin);
    }

    const email = String(data.email || '').trim().toLowerCase();
    if (!email.includes('@')) {
      return send(res, 400, { detail: 'E-mail invalido' }, reqOrigin);
    }

    const now = Date.now();
    let rec = db.get(email);
    if (!rec) {
      rec = { trialStart: now, activated: false, expiresAt: 0, deviceId: String(data.device_id || '') };
      db.set(email, rec);
      saveDb();
    }

    if (req.url === '/v1/license/check') {
      if (rec.activated && rec.expiresAt > now) {
        return send(res, 200, { status: 'active', days_left: Math.ceil((rec.expiresAt - now) / 86400000) }, reqOrigin);
      }
      const trialEnd = rec.trialStart + TRIAL_DAYS * 86400000;
      if (now < trialEnd) {
        return send(res, 200, { status: 'trial', days_left: Math.ceil((trialEnd - now) / 86400000) }, reqOrigin);
      }
      return send(res, 200, { status: 'expired', days_left: 0 }, reqOrigin);
    }

    if (req.url === '/v1/license/activate') {
      const provided = String(data.license_key || '').trim().toUpperCase();
      if (provided !== makeKey(email)) {
        return send(res, 403, { detail: 'Chave invalida para este e-mail' }, reqOrigin);
      }
      rec.activated = true;
      rec.expiresAt = now + 30 * 86400000;
      rec.deviceId = String(data.device_id || rec.deviceId || '');
      db.set(email, rec);
      saveDb();
      return send(res, 200, { status: 'active', days_left: 30 }, reqOrigin);
    }

    send(res, 404, { detail: 'Rota nao encontrada' }, reqOrigin);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(`API rodando em http://0.0.0.0:${PORT}`);
});
