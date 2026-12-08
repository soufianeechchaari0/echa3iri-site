'use strict';
const crypto = require('crypto');

const sha = (v) => crypto.createHash('sha256').update(String(v)).digest();
const safeEq = (a, b) => crypto.timingSafeEqual(sha(a), sha(b));

// Identifiants lus dans les variables d'environnement Vercel (jamais dans le code).
function credentials() {
  const user = process.env.ADMIN_USER || '';
  const pass = process.env.ADMIN_PASSWORD || '';
  return { user, pass, ok: user.length >= 3 && pass.length >= 12 };
}

function parseBasic(req) {
  const h = req.headers.authorization || '';
  if (!/^Basic /i.test(h)) return null;
  try {
    const raw = Buffer.from(h.slice(6).trim(), 'base64').toString('utf8');
    const i = raw.indexOf(':');
    if (i < 0) return null;
    return { user: raw.slice(0, i), pass: raw.slice(i + 1) };
  } catch (e) {
    return null;
  }
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Retourne true si la requete est authentifiee. Sinon repond lui-meme et retourne false.
async function requireAuth(req, res) {
  const c = credentials();
  baseHeaders(res);
  if (!c.ok) {
    res.statusCode = 503;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end("Admin desactive : definissez ADMIN_USER et ADMIN_PASSWORD (12 caracteres minimum) dans Vercel.");
    return false;
  }
  const got = parseBasic(req);
  // Les deux comparaisons sont toujours faites (temps constant).
  const okUser = safeEq(got ? got.user : '', c.user);
  const okPass = safeEq(got ? got.pass : '', c.pass);
  if (got && okUser && okPass) return true;
  await sleep(got ? 2000 : 0); // ralentit les essais de mots de passe
  res.statusCode = 401;
  res.setHeader('WWW-Authenticate', 'Basic realm="ECHA3IRI Admin", charset="UTF-8"');
  res.setHeader('Content-Type', 'text/plain; charset=utf-8');
  res.end('Authentification requise');
  return false;
}

function baseHeaders(res) {
  res.setHeader('Cache-Control', 'no-store, private');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow, noarchive');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Content-Security-Policy', "frame-ancestors 'none'");
}

// Protection CSRF : les identifiants Basic sont renvoyes automatiquement par le navigateur,
// donc on exige une requete du meme site avec un en-tete personnalise.
function sameOriginPost(req) {
  const sfs = req.headers['sec-fetch-site'];
  if (sfs && sfs !== 'same-origin') return false;
  const o = req.headers.origin;
  if (o) {
    try {
      if (new URL(o).host !== req.headers.host) return false;
    } catch (e) {
      return false;
    }
  }
  return req.headers['x-admin-request'] === '1' && /^application\/json/i.test(req.headers['content-type'] || '');
}

function json(res, code, obj) {
  res.statusCode = code;
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.end(JSON.stringify(obj));
}

module.exports = { requireAuth, sameOriginPost, json, baseHeaders };
