const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
const PORT = Number(process.env.PORT) || 3000;
const HOST = '0.0.0.0';
const ROOT_DIR = __dirname;
const UPLOADS_DIR = path.resolve(ROOT_DIR, 'uploads');

if (!fs.existsSync(UPLOADS_DIR)) {
  fs.mkdirSync(UPLOADS_DIR, { recursive: true });
}

const firebaseConfigPath = path.resolve(ROOT_DIR, 'firebase-applet-config.json');
let FIREBASE_PROJECT_ID = '';
try {
  const cfg = JSON.parse(fs.readFileSync(firebaseConfigPath, 'utf8'));
  FIREBASE_PROJECT_ID = String(cfg.projectId || '').trim();
} catch (err) {
  console.warn('No se pudo leer firebase-applet-config.json:', err.message);
}

app.disable('x-powered-by');
app.set('trust proxy', true);
app.use(express.json({ limit: '3mb' }));

// Block access to internal config, rules, specs, lockfiles, and source scripts
const BLOCKED_EXACT = new Set([
  '/server.js',
  '/package.json',
  '/package-lock.json',
  '/bun.lock',
  '/firestore.rules',
  '/firestore.rules.test.ts',
  '/firebase-blueprint.json',
  '/eslint.config.mjs',
  '/security_spec.md',
  '/.gitignore',
  '/.env',
  '/.env.example'
]);

app.use((req, res, next) => {
  const p = decodeURIComponent(req.path || '/');
  if (
    BLOCKED_EXACT.has(p) ||
    p.startsWith('/.git') ||
    p.startsWith('/.aistudio') ||
    p.startsWith('/node_modules') ||
    p.startsWith('/google-apps-script') ||
    p.startsWith('/public/assets/aistudio') ||
    p.startsWith('/assets/aistudio')
  ) {
    return res.status(404).send('Not found');
  }
  next();
});

// Cached Google x509 certificates for verifying Firebase Auth ID tokens
let certCache = { certs: null, expiresAt: 0 };

async function getGoogleCerts() {
  const now = Date.now();
  if (certCache.certs && now < certCache.expiresAt) {
    return certCache.certs;
  }
  const resp = await fetch('https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com');
  if (!resp.ok) {
    throw new Error('No se pudieron obtener certificados de autenticación');
  }
  const cacheControl = resp.headers.get('cache-control') || '';
  const maxAgeMatch = cacheControl.match(/max-age=(\d+)/i);
  const ttlMs = maxAgeMatch ? Number(maxAgeMatch[1]) * 1000 : 3600 * 1000;
  const certs = await resp.json();
  certCache = { certs, expiresAt: now + Math.max(60000, ttlMs) };
  return certs;
}

async function verifyFirebaseToken(authHeader) {
  if (!authHeader || typeof authHeader !== 'string' || !authHeader.startsWith('Bearer ')) {
    throw new Error('Token de autorización requerido');
  }
  const token = authHeader.slice(7).trim();
  const parts = token.split('.');
  if (parts.length !== 3) {
    throw new Error('Formato de token inválido');
  }
  const [headerB64, payloadB64, sigB64] = parts;
  let header;
  let payload;
  try {
    header = JSON.parse(Buffer.from(headerB64, 'base64url').toString('utf8'));
    payload = JSON.parse(Buffer.from(payloadB64, 'base64url').toString('utf8'));
  } catch {
    throw new Error('Token ilegible');
  }

  if (header.alg !== 'RS256' || typeof header.kid !== 'string' || !header.kid) {
    throw new Error('Algoritmo de token no soportado');
  }

  const certs = await getGoogleCerts();
  const certPem = certs[header.kid];
  if (!certPem) {
    throw new Error('Certificado de token inválido o expirado');
  }

  const verifier = crypto.createVerify('RSA-SHA256');
  verifier.update(`${headerB64}.${payloadB64}`);
  verifier.end();
  const signatureOk = verifier.verify(certPem, sigB64, 'base64url');
  if (!signatureOk) {
    throw new Error('Firma de token inválida');
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!FIREBASE_PROJECT_ID || payload.aud !== FIREBASE_PROJECT_ID) {
    throw new Error('Audiencia de proyecto inválida');
  }
  if (payload.iss !== `https://securetoken.google.com/${FIREBASE_PROJECT_ID}`) {
    throw new Error('Emisor de token inválido');
  }
  if (typeof payload.sub !== 'string' || !payload.sub || payload.sub.length > 128) {
    throw new Error('UID de usuario inválido');
  }
  if (typeof payload.email !== 'string' || !payload.email) {
    throw new Error('Token de usuario sin identificador');
  }
  if (typeof payload.exp !== 'number' || payload.exp <= nowSec) {
    throw new Error('Sesión expirada');
  }
  if (typeof payload.iat !== 'number' || payload.iat > nowSec + 300) {
    throw new Error('Timestamp de token inválido');
  }

  return payload;
}

function detectImageExtension(buffer) {
  if (!Buffer.isBuffer(buffer) || buffer.length < 12) return null;
  if (buffer[0] === 0xff && buffer[1] === 0xd8 && buffer[2] === 0xff) {
    return 'jpg';
  }
  if (
    buffer[0] === 0x89 &&
    buffer[1] === 0x50 &&
    buffer[2] === 0x4e &&
    buffer[3] === 0x47 &&
    buffer[4] === 0x0d &&
    buffer[5] === 0x0a &&
    buffer[6] === 0x1a &&
    buffer[7] === 0x0a
  ) {
    return 'png';
  }
  if (
    buffer.subarray(0, 4).toString('ascii') === 'RIFF' &&
    buffer.subarray(8, 12).toString('ascii') === 'WEBP'
  ) {
    return 'webp';
  }
  return null;
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, projectId: FIREBASE_PROJECT_ID || null });
});

app.post('/api/upload', async (req, res) => {
  try {
    await verifyFirebaseToken(req.headers.authorization);
  } catch (err) {
    return res.status(401).json({ error: err.message || 'No autorizado' });
  }

  try {
    const dataUrl = req.body && typeof req.body.dataUrl === 'string' ? req.body.dataUrl : '';
    const match = dataUrl.match(/^data:image\/(?:jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=]+)$/i);
    if (!match) {
      return res.status(400).json({ error: 'Formato de imagen inválido. Usa JPG, PNG o WebP.' });
    }
    const buf = Buffer.from(match[1], 'base64');
    if (buf.length === 0 || buf.length > 2 * 1024 * 1024) {
      return res.status(400).json({ error: 'La imagen excede el límite de 2 MB.' });
    }
    const ext = detectImageExtension(buf);
    if (!ext) {
      return res.status(400).json({ error: 'El archivo no corresponde a una imagen válida.' });
    }

    const fileName = `img-${crypto.randomUUID()}.${ext}`;
    const targetPath = path.resolve(UPLOADS_DIR, fileName);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
      return res.status(400).json({ error: 'Ruta inválida' });
    }
    await fs.promises.writeFile(targetPath, buf);
    return res.status(201).json({ url: `/uploads/${fileName}` });
  } catch (err) {
    console.error('Error al guardar imagen:', err);
    return res.status(500).json({ error: 'No se pudo guardar la imagen' });
  }
});

app.use('/uploads', express.static(UPLOADS_DIR, {
  setHeaders: (res) => {
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Cache-Control', 'public, max-age=31536000, immutable');
  }
}));

app.use(express.static(ROOT_DIR, {
  extensions: ['html']
}));

app.get('/', (_req, res) => {
  res.sendFile(path.join(ROOT_DIR, 'index.html'));
});

app.listen(PORT, HOST, () => {
  console.log(`La Concordia server listening on http://${HOST}:${PORT}`);
});
