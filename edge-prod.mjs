#!/usr/bin/env node
// Passerelle de production Pacehood (Supabase akkgynlwkzwkucfkzouv, fonction pacehood-api). Outil sans dépendance, Node 22. Jamais exécuté à ce jour.
// Seule écriture possible : PATCH de la fonction (fonction `put`). Jamais affiché : jeton, code, corps de réponse, nom du dépôt privé.
// Seuls des codes HTTP, des empreintes, des tailles et des motifs contrôlés sortent d’ici.
import fs from 'node:fs';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import { assertProductionMigrations, MigrationCheckError, parseAllowedPending, readBundleMigrations } from './migration-preflight.mjs';

const e = process.env; const SLUG = 'pacehood-api'; const REF = e.PROJECT_REF; const LIMIT = 5242880;
const API = `https://api.supabase.com/v1/projects/${REF}/functions/${SLUG}`;
// Sondes par la passerelle Worker de production (chemin réel de l’app) : l’origine Edge exige un JWT (verify_jwt) et répond 401 à tout appel anonyme.
const BASEURL = 'https://pacehood-v2-gateway-production.nathanael-dahan.workers.dev';
const H = (b) => crypto.createHash('sha256').update(b).digest('hex');
const out = (o) => console.log(JSON.stringify(o));
const fail = (m) => { out({ ok: false, error: String(m).slice(0, 300) }); process.exit(1); };
const need = (c, m) => { if (!c) fail(m); };
const sleep = (ms) => new Promise((s) => setTimeout(s, ms));
const hex = (v, n) => new RegExp(`^[0-9a-f]{${n}}$`).test(v ?? '');
need(REF === 'akkgynlwkzwkucfkzouv', 'projet inattendu');
const base = e.BASE_EZBR ?? ''; need(hex(base, 64), 'ezbr de base invalide');
const tok = (name, re) => { const t = e[name] ?? ''; need(re.test(t), `${name} absent ou de forme inattendue`); return t; };
async function mgmt(method, path, init = {}) {
  let r;
  try { r = await fetch(API + path, { method, headers: { Authorization: 'Bearer ' + tok('SUPABASE_FUNCTIONS_TOKEN', /^sbp_[A-Za-z0-9_-]{20,}$/), ...(init.headers ?? {}) }, body: init.body, signal: AbortSignal.timeout(init.timeout ?? 60000) }); }
  catch (x) { fail(`PROVIDER_NETWORK ${method} ${path.split('?')[0] || '/'} ${x?.name ?? 'erreur'}`); }
  if (!r.ok) fail(`PROVIDER_HTTP_${r.status} ${method} ${path.split('?')[0] || '/'}`);
  return r;
}
const meta = async () => { const j = await (await mgmt('GET', '')).json(); return { slug: j.slug, version: j.version, status: j.status, verify_jwt: j.verify_jwt, entrypoint_path: j.entrypoint_path, import_map_path: j.import_map_path, ezbr_sha256: j.ezbr_sha256 }; };
const sameShape = (m, ref) => m.slug === SLUG && m.status === 'ACTIVE' && m.verify_jwt === true && m.verify_jwt === ref.verify_jwt && m.entrypoint_path === ref.entrypoint_path && m.import_map_path === ref.import_map_path;
const validShape = (m) => m.slug === SLUG && m.status === 'ACTIVE' && m.verify_jwt === true && !!m.entrypoint_path && !!m.import_map_path;
/** Paquet EZBR : empreinte exacte, signature, Brotli lisible, taille plausible, sous la limite du fournisseur. */
function checkPkg(b, sha, tag = 'STOP_PACKAGE') {
  need(b.length < LIMIT && H(b) === sha, `${tag} empreinte ou taille du paquet inattendue`); need(b.subarray(0, 4).toString('latin1') === 'EZBR', `${tag} signature EZBR absente`);
  let z; try { z = zlib.brotliDecompressSync(b.subarray(4), { maxOutputLength: 64e6 }); } catch { fail(`${tag} décompression Brotli impossible`); }
  need(z.length > 1e6 && z.length < 64e6, `${tag} taille de l’ESZIP inattendue`); return b;
}
const readPkg = (file, sha, tag) => checkPkg(fs.readFileSync(file), sha, tag);
/** Zip de l’artefact : l’entrée du nom attendu parmi 8 fichiers au plus (lecture minimale du répertoire central, sans dépendance). */
function unzipOne(z, name) {
  const i = z.lastIndexOf(Buffer.from([0x50, 0x4b, 5, 6])); need(i >= 0 && z.length - i >= 22, 'STOP_SOURCE zip illisible');
  const count = z.readUInt16LE(i + 10); need(count >= 1 && count <= 8, 'STOP_SOURCE nombre de fichiers du zip inattendu');
  let o = z.readUInt32LE(i + 16); let hit = null;
  for (let k = 0; k < count; k++) {
    need(o + 46 <= z.length && z.readUInt32LE(o) === 0x02014b50, 'STOP_SOURCE répertoire du zip illisible');
    const nl = z.readUInt16LE(o + 28), xl = z.readUInt16LE(o + 30), cl = z.readUInt16LE(o + 32);
    if (z.subarray(o + 46, o + 46 + nl).toString() === name) { need(hit === null, 'STOP_SOURCE entrée en double'); hit = o; }
    o += 46 + nl + xl + cl;
  }
  need(hit !== null, 'STOP_SOURCE entrée attendue absente du zip'); o = hit;
  const flag = z.readUInt16LE(o + 8), meth = z.readUInt16LE(o + 10), csz = z.readUInt32LE(o + 20), usz = z.readUInt32LE(o + 24), lho = z.readUInt32LE(o + 42);
  need(!(flag & 1) && (meth === 0 || meth === 8) && usz <= LIMIT, 'STOP_SOURCE entrée du zip inattendue');
  need(z.readUInt32LE(lho) === 0x04034b50, 'STOP_SOURCE en-tête local illisible');
  const s = lho + 30 + z.readUInt16LE(lho + 26) + z.readUInt16LE(lho + 28); const d = z.subarray(s, s + csz); need(d.length === csz, 'STOP_SOURCE zip tronqué');
  let r; try { r = meth === 0 ? d : zlib.inflateRawSync(d, { maxOutputLength: LIMIT }); } catch { fail('STOP_SOURCE décompression du zip impossible'); }
  need(r.length === usz, 'STOP_SOURCE taille du fichier du zip inattendue'); return r;
}
// Lecture seule du dépôt privé (jeton Actions:read) : le journal ne porte jamais le nom du dépôt, seulement un libellé.
async function gh(label, path, redirect = false) {
  let r; const t = tok('SOURCE_READ_TOKEN', /^github_pat_[A-Za-z0-9_]{20,}$/);
  try { r = await fetch('https://api.github.com' + path, { redirect: 'manual', headers: { Authorization: 'Bearer ' + t, Accept: 'application/vnd.github+json', 'X-GitHub-Api-Version': '2022-11-28', 'User-Agent': 'pacehood-deploy-gate' }, signal: AbortSignal.timeout(60000) }); }
  catch (x) { fail(`SOURCE_NETWORK ${label} ${x?.name ?? 'erreur'}`); }
  if (redirect && r.status === 302) return r;
  if (redirect || !r.ok) fail(`SOURCE_HTTP_${r.status} ${label}`);
  return r;
}
/** Un seul PATCH (SEULE écriture). verify_jwt, entrypoint et import map = ceux relevés avant l’envoi, jamais déduits. */
async function checkMigrations(bundle, { source, rollback } = {}) {
  try {
    const manifests = [{ label: 'paquet à publier', migrations: readBundleMigrations(bundle, source) }];
    if (rollback) manifests.push({ label: 'paquet de retour', migrations: readBundleMigrations(rollback) });
    const allowPending = parseAllowedPending(e.ALLOW_PENDING_MIGRATIONS);
    const count = await assertProductionMigrations(manifests, e.SUPABASE_MIGRATIONS_READ_TOKEN || e.SUPABASE_FUNCTIONS_TOKEN, fetch, { allowPending });
    out({ ok: true, check: 'migrations', count, sourceSha: manifests[0].migrations.sourceSha, rollbackChecked: Boolean(rollback), allowPending });
  } catch (error) {
    fail('STOP_MIGRATIONS ' + (error instanceof MigrationCheckError ? error.message : 'contrôle impossible'));
  }
}

async function put(b, ref, { rollback, source, checkState, marker } = {}) {
  await checkMigrations(b, { source, rollback });
  if (checkState) await checkState();
  if (marker) fs.writeFileSync(marker, '1', { flag: 'wx' });
  const q = new URLSearchParams({ verify_jwt: String(ref.verify_jwt), entrypoint_path: ref.entrypoint_path, import_map_path: ref.import_map_path, ezbr_sha256: H(b) });
  const r = await mgmt('PATCH', '?' + q.toString(), { body: b, headers: { 'Content-Type': 'application/vnd.denoland.eszip' }, timeout: 240000 });
  let v = null; try { v = (await r.json()).version ?? null; } catch { /* corps non lu, volontairement */ }
  return v;
}
async function waitFor(sha, ref, tries = 12) {
  let m = null;
  for (let i = 0; i < tries; i++) { m = await meta(); if (m.ezbr_sha256 === sha && sameShape(m, ref)) return { ok: true, meta: m }; await sleep(5000); }
  return { ok: false, meta: m };
}
// Sondes anonymes en GET (aucune donnée, aucune session) : codes avant/après identiques ; santé, session et captcha exigés.
const PROBES = ['/_api/app/release?platform=ios', '/_api/app/release?platform=android', '/_api/auth/session', '/_api/security/captcha', '/_api/profile/me', '/_api/clubs/list', '/_api/runs/list'];
// Codes exigés (relevés le 03/12 sur la v6 servie) ; les autres sondes doivent seulement rester identiques avant et après l’envoi.
const FIXED = { '/_api/auth/session': 401, '/_api/security/captcha': 200, '/_api/app/release?platform=ios': 200, '/_api/app/release?platform=android': 200 };
async function probe(path) {
  try {
    const r = await fetch(BASEURL + path, { signal: AbortSignal.timeout(45000) }); let extra = null;
    if (path === '/_api/security/captcha' && r.status === 200) { try { extra = H(String((await r.json()).siteKey ?? '')); } catch { extra = 'illisible'; } }
    return { status: r.status, extra };
  } catch { return { status: 0, extra: null }; }
}
const probeAll = async () => { const o = {}; for (const p of PROBES) o[p] = await probe(p); return o; };
const statuses = (o) => Object.fromEntries(Object.entries(o).map(([k, v]) => [k, v.status]));
const offFixed = (o) => Object.entries(o).filter(([k, v]) => FIXED[k] !== undefined && v.status !== FIXED[k]).map(([k, v]) => `${k}: ${v.status} ≠ ${FIXED[k]}`);
const diffProbes = (b, a) => Object.keys(b).filter((k) => !a[k] || a[k].status !== b[k].status || a[k].extra !== b[k].extra).map((k) => `${k}: ${b[k].status}→${a[k]?.status}`).concat(offFixed(a));
const readJson = (f) => JSON.parse(fs.readFileSync(f, 'utf8'));

const [cmd, ...args] = process.argv.slice(2);
if (cmd === 'check-inputs') {
  // Entrées publiques seulement. deploy : EXPECT_SHA256 = candidat ; rollback : EXPECT_SHA256 = base à réinstaller (égale à BASE_EZBR) et CURRENT_EZBR = paquet servi.
  const [kind] = args; need(kind === 'deploy' || kind === 'rollback', 'type inconnu');
  need(/^[0-9]{5,15}$/.test(e.RUN_ID ?? ''), 'run_id invalide'); need(/^[A-Za-z0-9-]{6,40}$/.test(e.GO_ID ?? ''), 'go_id invalide'); need(hex(e.EXPECT_SHA256, 64), 'sha256 invalide');
  need(e.PINNED_BASE_EZBR === base, 'ezbr de base différent de la base épinglée dans le workflow'); need(hex(e.PINNED_BASE_EZBR, 64), 'base épinglée invalide');
  if (kind === 'deploy') { need(e.EXPECT_SHA256 !== base, 'le candidat est identique à la base'); need(hex(e.CAND_SHA, 40) && e.ARTIFACT_NAME === 'precontrole-edge-' + e.CAND_SHA, 'cand_sha invalide ou artefact incohérent'); }
  else { need(e.EXPECT_SHA256 === base, 'le paquet à réinstaller doit être la base épinglée'); need(hex(e.CURRENT_EZBR, 64) && e.CURRENT_EZBR !== base, 'paquet servi attendu invalide ou déjà égal à la base'); }
  out({ ok: true, check: 'check-inputs', kind });
} else if (cmd === 'fetch-zip') {
  const [file] = args; const repo = e.SOURCE_REPO; need(/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo ?? '') && /^[0-9]{5,15}$/.test(e.RUN_ID ?? ''), 'source invalide'); need(/^[a-z0-9-]{6,60}$/.test(e.ARTIFACT_NAME ?? ''), 'nom d’artefact invalide');
  const run = await (await gh('run', `/repos/${repo}/actions/runs/${e.RUN_ID}`)).json();
  need(run.status === 'completed' && run.conclusion === 'success' && String(run.repository?.full_name).toLowerCase() === repo.toLowerCase(), 'STOP_SOURCE run introuvable, non terminé ou en échec');
  if (e.CAND_SHA) {
    need(run.event === 'workflow_dispatch' && run.path === '.github/workflows/v2-precontrole-edge-production.yml' &&
      run.head_branch === 'main', 'STOP_SOURCE provenance du précontrôle inattendue');
  }
  const arts = ((await (await gh('artifacts', `/repos/${repo}/actions/runs/${e.RUN_ID}/artifacts?per_page=100`)).json()).artifacts ?? []).filter((a) => a.name === e.ARTIFACT_NAME);
  need(arts.length === 1 && !arts[0].expired && arts[0].size_in_bytes < 2 * LIMIT, 'STOP_SOURCE artefact absent, multiple ou expiré');
  const loc = (await gh('zip', `/repos/${repo}/actions/artifacts/${arts[0].id}/zip`, true)).headers.get('location'); need(loc?.startsWith('https://'), 'STOP_SOURCE redirection inattendue');
  const r = await fetch(loc, { signal: AbortSignal.timeout(120000) }); need(r.ok, `SOURCE_HTTP_${r.status} blob`); const z = Buffer.from(await r.arrayBuffer());
  need(z.length < 2 * LIMIT, 'STOP_SOURCE zip trop gros'); fs.writeFileSync(file, z); out({ ok: true, check: 'fetch-zip', zipBytes: z.length, zipSha256: H(z) });
} else if (cmd === 'unzip') {
  const [zipFile, name, outFile, sha] = args; need(hex(sha, 64), 'empreinte attendue invalide');
  const b = checkPkg(unzipOne(fs.readFileSync(zipFile), name), sha, 'STOP_SOURCE'); fs.writeFileSync(outFile, b); out({ ok: true, check: 'unzip', bytes: b.length, ezbrSha256: H(b) });
} else if (cmd === 'verify-migrations') {
  const [file, digest, source] = args;
  need(hex(digest, 64) && (!source || hex(source, 40)), 'empreinte ou source du paquet invalide');
  await checkMigrations(readPkg(file, digest), { source });
} else if (cmd === 'probe') {
  const o = await probeAll(); fs.writeFileSync(args[0], JSON.stringify(o)); const off = offFixed(o);
  out({ ok: off.length === 0, check: 'probe', statuses: statuses(o), off }); if (off.length) process.exit(1);
} else if (cmd === 'pre') {
  const m = await meta(); need(m.ezbr_sha256 === base, `STOP_BASELINE_DRIFT empreinte servie ${String(m.ezbr_sha256).slice(0, 8)} (version ${m.version}) ≠ base ${base.slice(0, 8)}`); need(validShape(m), 'STOP_CONFIG_DRIFT statut ou configuration illisible');
  fs.writeFileSync(args[0], JSON.stringify(m)); out({ ok: true, check: 'pre', version: m.version, ezbr_sha256: m.ezbr_sha256, status: m.status, verify_jwt: m.verify_jwt });
} else if (cmd === 'fetch-rollback') {
  // LECTURE SEULE : GET /body du paquet réellement servi, vérifié contre la base ; seul un paquet d’empreinte BASE_EZBR est écrit (réemballé en Brotli, qualité 6 d’abord : forme qui reproduit l’empreinte servie de la v6, vérifiée le 03/12).
  const [file, beforeMeta] = args; const ref = readJson(beforeMeta); const m = await meta(); need(m.ezbr_sha256 === base && sameShape(m, ref) && m.version === ref.version, 'STOP_BASELINE_DRIFT avant lecture du paquet');
  const raw = Buffer.from(await (await mgmt('GET', '/body', { timeout: 120000 })).arrayBuffer()); let b = raw, form = 'ezbr';
  if (raw.subarray(0, 4).toString('latin1') !== 'EZBR') { form = 'eszip'; need(raw.length > 1e6 && raw.length < 64e6, 'STOP_ROLLBACK corps illisible'); for (const q of [6, 9, 11]) { b = Buffer.concat([Buffer.from('EZBR'), zlib.brotliCompressSync(raw, { params: { [zlib.constants.BROTLI_PARAM_QUALITY]: q } })]); if (H(b) === base) { form = 'eszip-q' + q; break; } } }
  checkPkg(b, base, 'STOP_ROLLBACK'); fs.writeFileSync(file, b); out({ ok: true, check: 'fetch-rollback', form, bytesRead: raw.length, ezbrSha256: H(b), version: m.version });
} else if (cmd === 'put') {
  const [file, expectNew, beforeProbes, rollbackFile, beforeMeta] = args; const ref = readJson(beforeMeta);
  need(!fs.existsSync(beforeProbes + '.attempted'), 'ALREADY_ATTEMPTED');
  need(rollbackFile && fs.existsSync(rollbackFile), 'STOP_ROLLBACK paquet de retour absent : aucun envoi'); const backup = readPkg(rollbackFile, base, 'STOP_ROLLBACK');
  need(hex(expectNew, 64) && expectNew !== base && hex(e.CAND_SHA, 40), 'empreinte ou SHA source du candidat invalide');
  const b = readPkg(file, expectNew);
  const v = await put(b, ref, {
    rollback: backup, source: e.CAND_SHA, marker: beforeProbes + '.attempted',
    checkState: async () => {
      const current = await meta();
      need(current.ezbr_sha256 === base && current.version === ref.version && sameShape(current, ref), 'STOP_BASELINE_DRIFT juste avant l’envoi');
    },
  });
  out({ ok: true, check: 'put', versionBefore: ref.version, versionReturned: v, sent: H(b), bytes: b.length });
} else if (cmd === 'post') {
  const ref = readJson(args[1]); const w = await waitFor(args[0], ref);
  out({ ok: w.ok, check: 'post', version: w.meta?.version, ezbr_sha256: w.meta?.ezbr_sha256, status: w.meta?.status, verify_jwt: w.meta?.verify_jwt }); if (!w.ok) process.exit(1);
} else if (cmd === 'verify-http') {
  // Premier essai immédiat, puis jusqu'à 4 autres espacés de 5 s (même logique que `post`/waitFor) avant de conclure à un
  // échec réel : le plan de contrôle (Management API) peut confirmer la nouvelle version avant que tous les nœuds qui
  // servent réellement le trafic ne l'aient reçue (propagation), ce qui donnerait sinon un faux échec puis un retour
  // arrière inutile d'un envoi en réalité réussi. Un vrai problème de code, lui, ne se résorbe pas tout seul en 20 s.
  let after = await probeAll(); let d = diffProbes(readJson(args[0]), after);
  for (let i = 0; d.length && i < 4; i++) { await sleep(5000); after = await probeAll(); d = diffProbes(readJson(args[0]), after); }
  out({ ok: d.length === 0, check: 'verify-http', diffs: d, statuses: statuses(after) }); if (d.length) process.exit(1);
} else if (cmd === 'verify-fixed') {
  const after = await probeAll(); const off = offFixed(after); out({ ok: off.length === 0, check: 'verify-fixed', off, statuses: statuses(after) }); if (off.length) process.exit(1);
} else if (cmd === 'restore') {
  // Rien n’est renvoyé si aucun envoi n’a été tenté (marqueur .attempted écrit par `put` AVANT le PATCH). Sinon : paquet de retour renvoyé, état relu après 30 s.
  const [file, beforeProbes, beforeMeta] = args;
  if (!fs.existsSync(beforeProbes + '.attempted')) out({ ok: true, check: 'restore', action: 'aucun envoi tenté : aucune écriture' });
  else {
    const ref = readJson(beforeMeta); need(file && fs.existsSync(file), 'STOP_ROLLBACK paquet de retour absent : restauration impossible');
    const v = await put(readPkg(file, base, 'STOP_ROLLBACK'), ref); const w = await waitFor(base, ref, 18); let stable = false;
    if (w.ok) { await sleep(30000); const m2 = await meta(); stable = m2.ezbr_sha256 === base && sameShape(m2, ref); }
    let d = ['non vérifié (paquet de retour non servi de façon stable)']; if (stable) d = diffProbes(readJson(beforeProbes), await probeAll());
    out({ ok: stable && d.length === 0, check: 'restore', action: 'paquet de retour renvoyé, état relu après 30 s', stable, versionReturned: v, ezbr_sha256: w.meta?.ezbr_sha256, diffs: d }); if (!(stable && d.length === 0)) process.exit(1);
  }
} else if (cmd === 'rollback-put') {
  // Retour arrière après coup : paquet de base issu du dépôt privé, UN seul PATCH. Le paquet servi doit être exactement CURRENT_EZBR.
  const [pkg, metaOut, marker] = args; const cur = e.CURRENT_EZBR; need(hex(cur, 64) && cur !== base, 'paquet servi attendu invalide ou déjà égal à la base'); need(!fs.existsSync(marker), 'ALREADY_ATTEMPTED');
  const b = readPkg(pkg, base, 'STOP_ROLLBACK'); const m = await meta(); need(m.ezbr_sha256 === cur, `STOP_STATE_DRIFT empreinte servie ${String(m.ezbr_sha256).slice(0, 8)} ≠ annoncée ${cur.slice(0, 8)}`); need(validShape(m), 'STOP_CONFIG_DRIFT statut ou configuration illisible');
  fs.writeFileSync(metaOut, JSON.stringify(m));
  const v = await put(b, m, {
    marker,
    checkState: async () => {
      const current = await meta();
      need(current.ezbr_sha256 === cur && current.version === m.version && sameShape(current, m), 'STOP_STATE_DRIFT avant retour arrière');
    },
  });
  out({ ok: true, check: 'rollback-put', versionBefore: m.version, versionReturned: v, sent: H(b), bytes: b.length });
} else fail('commande inconnue');
