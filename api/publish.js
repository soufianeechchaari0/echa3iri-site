'use strict';
const { requireAuth, sameOriginPost, json } = require('./_lib');

const REPO = process.env.GITHUB_REPO || 'soufianeechchaari0/echa3iri-site';
const BRANCH = process.env.GITHUB_BRANCH || 'main';
const TOKEN = process.env.GITHUB_TOKEN || '';
const PREFIX = 'public/'; // le site public vit dans public/

// Seuls ces fichiers peuvent etre ecrits depuis l'admin. Jamais index.html, api/, private/, vercel.json...
const ALLOWED = [
  /^data\/store\.(json|js)$/,
  /^images\/[A-Za-z0-9._-]{1,90}\.(jpe?g|png|webp)$/,
  /^l\/[a-z0-9-]{1,60}\.html$/,
  /^(feed\.csv|sitemap\.xml|robots\.txt)$/,
];
const allowed = (p) => typeof p === 'string' && !p.includes('..') && ALLOWED.some((r) => r.test(p));

async function gh(path, opts) {
  const r = await fetch('https://api.github.com/repos/' + REPO + path, {
    ...(opts || {}),
    headers: {
      Authorization: 'Bearer ' + TOKEN,
      Accept: 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'Content-Type': 'application/json',
      'User-Agent': 'echa3iri-admin',
    },
  });
  const j = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error('GitHub ' + r.status + (j.message ? ' : ' + String(j.message).slice(0, 120) : ''));
  return j;
}

module.exports = async (req, res) => {
  if (!(await requireAuth(req, res))) return;

  if (req.method === 'GET') {
    return json(res, 200, { ok: !!TOKEN, repo: REPO, branch: BRANCH, configured: !!TOKEN });
  }
  if (req.method !== 'POST') return json(res, 405, { error: 'Methode non autorisee' });
  if (!sameOriginPost(req)) return json(res, 403, { error: 'Requete refusee' });
  if (!TOKEN) return json(res, 503, { error: 'GITHUB_TOKEN non configure dans Vercel' });

  const b = req.body && typeof req.body === 'object' ? req.body : {};
  try {
    if (b.action === 'blob') {
      if (!allowed(b.path)) return json(res, 400, { error: 'Fichier non autorise : ' + String(b.path).slice(0, 80) });
      if (typeof b.content !== 'string' || !/^[A-Za-z0-9+/=]*$/.test(b.content) || b.content.length > 3500000)
        return json(res, 400, { error: 'Contenu invalide ou trop volumineux (3 Mo max par fichier)' });
      const blob = await gh('/git/blobs', { method: 'POST', body: JSON.stringify({ content: b.content, encoding: 'base64' }) });
      return json(res, 200, { sha: blob.sha });
    }
    if (b.action === 'commit') {
      const files = Array.isArray(b.files) ? b.files : [];
      if (!files.length || files.length > 200) return json(res, 400, { error: 'Liste de fichiers invalide' });
      for (const f of files) {
        if (!allowed(f.path) || !/^[0-9a-f]{40}$/.test(f.sha || '')) return json(res, 400, { error: 'Fichier non autorise' });
      }
      const msg = String(b.message || 'Mise a jour depuis l\'admin').replace(/[\r\n]+/g, ' ').slice(0, 100);
      const ref = await gh('/git/ref/heads/' + BRANCH);
      const head = await gh('/git/commits/' + ref.object.sha);
      const tree = await gh('/git/trees', {
        method: 'POST',
        body: JSON.stringify({
          base_tree: head.tree.sha,
          tree: files.map((f) => ({ path: PREFIX + f.path, mode: '100644', type: 'blob', sha: f.sha })),
        }),
      });
      const commit = await gh('/git/commits', {
        method: 'POST',
        body: JSON.stringify({ message: 'Admin: ' + msg, tree: tree.sha, parents: [ref.object.sha] }),
      });
      await gh('/git/refs/heads/' + BRANCH, { method: 'PATCH', body: JSON.stringify({ sha: commit.sha, force: false }) });
      return json(res, 200, { ok: true, commit: commit.sha });
    }
    return json(res, 400, { error: 'Action inconnue' });
  } catch (e) {
    return json(res, 502, { error: String(e.message || e).slice(0, 200) });
  }
};
