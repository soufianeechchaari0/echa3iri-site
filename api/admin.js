'use strict';
const fs = require('fs');
const path = require('path');
const { requireAuth, baseHeaders } = require('./_lib');

// Sert private/admin.html uniquement apres authentification.
// Le fichier n'est pas dans le dossier public : il n'est jamais servi directement.
module.exports = async (req, res) => {
  if (req.method !== 'GET' && req.method !== 'HEAD') {
    res.statusCode = 405;
    res.setHeader('Allow', 'GET, HEAD');
    return res.end();
  }
  if (!(await requireAuth(req, res))) return;
  try {
    const candidates = [
      path.join(__dirname, '..', 'private', 'admin.html'),
      path.join(process.cwd(), 'private', 'admin.html'),
    ];
    const file = candidates.find((f) => fs.existsSync(f));
    const html = fs.readFileSync(file);
    baseHeaders(res);
    res.statusCode = 200;
    res.setHeader('Content-Type', 'text/html; charset=utf-8');
    res.end(req.method === 'HEAD' ? undefined : html);
  } catch (e) {
    res.statusCode = 500;
    res.setHeader('Content-Type', 'text/plain; charset=utf-8');
    res.end('admin.html introuvable');
  }
};
