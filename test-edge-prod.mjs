#!/usr/bin/env node
// Essais à sec de edge-prod.mjs : AUCUN réseau, AUCUN secret, aucune écriture hors dossier temporaire. Lancé par les workflows avant tout accès aux jetons.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';
import crypto from 'node:crypto';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { assertProductionMigrations, migrationDrift, parseAllowedPending, parseMigrationModule } from './migration-preflight.mjs';

const TOOL = path.join(path.dirname(fileURLToPath(import.meta.url)), 'edge-prod.mjs'); const SRC = fs.readFileSync(TOOL, 'utf8');
const BASE = '7164b364f058d047f9518c3ede41158e12984ef5785be08c92dfd329c9a32456', CAND = 'b'.repeat(64), CUR = 'd'.repeat(64);
const ENV = { PATH: process.env.PATH, PROJECT_REF: 'akkgynlwkzwkucfkzouv', BASE_EZBR: BASE, PINNED_BASE_EZBR: BASE };
const run = (args, env = {}) => { const r = spawnSync(process.execPath, [TOOL, ...args], { env: { ...ENV, ...env }, encoding: 'utf8', timeout: 20000 }); return { code: r.status, out: (r.stdout || '').trim() }; };
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'edge-prod-test-')); const T = (f) => path.join(tmp, f);
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
let n = 0; const ok = (name) => { n++; console.log(`ok ${n} - ${name}`); };
// Paquet EZBR de test (ESZIP factice de 1,2 Mo, Brotli) et zip d’artefact à un fichier (octets bruts, sans dépendance).
const ezbr = Buffer.concat([Buffer.from('EZBR'), zlib.brotliCompressSync(Buffer.alloc(1.2e6, 7))]); const EZ = sha(ezbr);
const zip = (name, data, meth = 8) => {
  const d = meth === 8 ? zlib.deflateRawSync(data) : data, nm = Buffer.from(name), u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; }, u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const local = Buffer.concat([u32(0x04034b50), u16(20), u16(0), u16(meth), u32(0), u32(0), u32(d.length), u32(data.length), u16(nm.length), u16(0), nm, d]);
  const cen = Buffer.concat([u32(0x02014b50), u16(20), u16(20), u16(0), u16(meth), u32(0), u32(0), u32(d.length), u32(data.length), u16(nm.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(0), nm]);
  return Buffer.concat([local, cen, u32(0x06054b50), u16(0), u16(0), u16(1), u16(1), u32(cen.length), u32(local.length), u16(0)]);
};

const zipMany = (entries) => {
  const u16 = (v) => { const b = Buffer.alloc(2); b.writeUInt16LE(v); return b; }, u32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
  const locals = [], cens = []; let off = 0;
  for (const [name, data] of entries) { const d = zlib.deflateRawSync(data), nm = Buffer.from(name);
    const local = Buffer.concat([u32(0x04034b50), u16(20), u16(0), u16(8), u32(0), u32(0), u32(d.length), u32(data.length), u16(nm.length), u16(0), nm, d]);
    cens.push(Buffer.concat([u32(0x02014b50), u16(20), u16(20), u16(0), u16(8), u32(0), u32(0), u32(d.length), u32(data.length), u16(nm.length), u16(0), u16(0), u16(0), u16(0), u32(0), u32(off), nm])); locals.push(local); off += local.length; }
  const cen = Buffer.concat(cens); return Buffer.concat([...locals, cen, u32(0x06054b50), u16(0), u16(0), u16(entries.length), u16(entries.length), u32(cen.length), u32(off), u16(0)]);
};

// 1. Garde-fous statiques et constantes
assert.equal((SRC.match(/'PATCH'/g) || []).length, 1); assert.ok(!/mgmt\('(POST|PUT|DELETE)'/.test(SRC)); assert.equal((SRC.match(/console\./g) || []).length, 1); ok('un seul PATCH, aucune autre écriture, un seul point d’affichage');
assert.ok(!SRC.includes('nathanaeldahan') && !/sbp_[A-Za-z0-9]{20}|github_pat_[A-Za-z0-9]{20}/.test(SRC)); ok('aucun nom de dépôt ni valeur de jeton dans l’outil');
assert.equal(run(['probe', 'x'], { PROJECT_REF: 'twykbtqluyigexpccrsn' }).code, 1); ok('projet autre que la production refusé (recette incluse)');
assert.equal(run(['probe', 'x'], { BASE_EZBR: 'zz' }).code, 1); assert.equal(run(['inconnue']).code, 1); ok('base invalide et commande inconnue refusées');

// 2. Entrées publiques
const CS = 'c'.repeat(40); const dep = { RUN_ID: '123456789', GO_ID: 'GO-PROD-0001', EXPECT_SHA256: CAND, CAND_SHA: CS, ARTIFACT_NAME: 'precontrole-edge-' + CS };
assert.equal(run(['check-inputs', 'deploy'], dep).code, 0); ok('deploy : entrées valides acceptées');
for (const bad of [{ RUN_ID: '12' }, { GO_ID: 'a b' }, { EXPECT_SHA256: 'xyz' }, { EXPECT_SHA256: BASE }, { PINNED_BASE_EZBR: CAND }, { CAND_SHA: 'xyz' }, { ARTIFACT_NAME: 'candidat-edge-production' }]) assert.equal(run(['check-inputs', 'deploy'], { ...dep, ...bad }).code, 1);
ok('deploy : run, go_id, empreinte, candidat égal à la base et base différente de la base épinglée refusés');
const rb = { ...dep, EXPECT_SHA256: BASE, CURRENT_EZBR: CUR }; assert.equal(run(['check-inputs', 'rollback'], rb).code, 0);
for (const bad of [{ EXPECT_SHA256: CAND }, { CURRENT_EZBR: BASE }, { CURRENT_EZBR: 'zz' }]) assert.equal(run(['check-inputs', 'rollback'], { ...rb, ...bad }).code, 1);
ok('rollback : accepté ; paquet à réinstaller autre que la base, servi égal à la base ou invalide refusés');

// 3. Zip d’artefact et paquet
const E = { BASE_EZBR: EZ }; const un = (f, name, sh = EZ) => run(['unzip', f, name, T('o.ezbr'), sh], E);
fs.writeFileSync(T('a.zip'), zip('cand.ezbr', ezbr)); assert.equal(un(T('a.zip'), 'cand.ezbr').code, 0); assert.ok(fs.readFileSync(T('o.ezbr')).equals(ezbr)); ok('zip valide : paquet extrait à l’identique');
fs.writeFileSync(T('s.zip'), zip('cand.ezbr', ezbr, 0)); assert.equal(un(T('s.zip'), 'cand.ezbr').code, 0); ok('zip non compressé accepté');
assert.equal(un(T('a.zip'), 'autre.ezbr').code, 1); assert.equal(un(T('a.zip'), 'cand.ezbr', 'e'.repeat(64)).code, 1); ok('nom de fichier ou empreinte différents refusés');
fs.writeFileSync(T('t.zip'), fs.readFileSync(T('a.zip')).subarray(0, 100)); assert.equal(un(T('t.zip'), 'cand.ezbr').code, 1); ok('zip tronqué refusé');
fs.writeFileSync(T('m.zip'), zipMany([['cand.ezbr.sha256', Buffer.from(EZ)], ['cand.ezbr', ezbr], ['manifest.json', Buffer.from('{}')]])); assert.equal(un(T('m.zip'), 'cand.ezbr').code, 0); assert.ok(fs.readFileSync(T('o.ezbr')).equals(ezbr)); ok('artefact du précontrôle (trois fichiers) : cand.ezbr extrait à l’identique');
fs.writeFileSync(T('d.zip'), zipMany([['cand.ezbr', ezbr], ['cand.ezbr', ezbr]])); assert.equal(un(T('d.zip'), 'cand.ezbr').code, 1); ok('entrée en double refusée');
fs.writeFileSync(T('n.zip'), zipMany(Array.from({ length: 9 }, (_, k) => ['f' + k, Buffer.from('x')]))); assert.equal(un(T('n.zip'), 'f0').code, 1); ok('plus de huit fichiers refusé');
const bad = Buffer.concat([Buffer.from('XXXX'), ezbr.subarray(4)]); fs.writeFileSync(T('b.zip'), zip('cand.ezbr', bad)); assert.equal(un(T('b.zip'), 'cand.ezbr', sha(bad)).code, 1); ok('paquet sans signature EZBR refusé');

// 4. Aucun envoi sans garde-fous, aucun réseau
const probes = T('probes.json'), mt = T('meta.json'); fs.writeFileSync(probes, '{}'); fs.writeFileSync(mt, '{"verify_jwt":false,"entrypoint_path":"a","import_map_path":"b","version":6}'); fs.writeFileSync(T('base.ezbr'), ezbr); fs.writeFileSync(T('cand.ezbr'), ezbr);
let r = run(['restore', T('absent'), probes, mt], E); assert.equal(r.code, 0); assert.match(r.out, /aucun envoi tenté : aucune écriture/); ok('restore sans marqueur .attempted : aucune écriture, sans jeton ni réseau');
fs.writeFileSync(probes + '.attempted', '1'); r = run(['restore', T('absent'), probes, mt], E); assert.equal(r.code, 1); assert.match(r.out, /STOP_ROLLBACK/); ok('restore avec marqueur mais sans paquet de retour : arrêt explicite');
fs.rmSync(probes + '.attempted'); r = run(['put', T('cand.ezbr'), CAND, probes, T('absent'), mt], E); assert.equal(r.code, 1); assert.match(r.out, /STOP_ROLLBACK/); ok('put sans paquet de retour : aucun envoi');
fs.writeFileSync(probes + '.attempted', '1'); r = run(['put', T('cand.ezbr'), CAND, probes, T('base.ezbr'), mt], E); assert.equal(r.code, 1); assert.match(r.out, /ALREADY_ATTEMPTED/); ok('put rejoué : refusé (un seul envoi)');
r = run(['rollback-put', T('base.ezbr'), T('m'), T('mk')], { ...E, CURRENT_EZBR: EZ }); assert.equal(r.code, 1); assert.match(r.out, /déjà égal à la base/); ok('rollback-put : paquet servi déjà égal à la base refusé');
r = run(['rollback-put', T('base.ezbr'), T('m'), T('mk')], { ...E, BASE_EZBR: CAND, CURRENT_EZBR: CUR }); assert.equal(r.code, 1); assert.match(r.out, /STOP_ROLLBACK/); ok('rollback-put : paquet qui n’est pas la base refusé avant tout réseau');
r = run(['pre', T('m')]); assert.equal(r.code, 1); assert.match(r.out, /SUPABASE_FUNCTIONS_TOKEN absent/); ok('pre sans jeton : arrêt avant tout réseau');
r = run(['pre', T('m')], { SUPABASE_FUNCTIONS_TOKEN: 'sbp_MARQ' }); assert.equal(r.code, 1); assert.ok(!r.out.includes('MARQ')); ok('jeton Supabase de forme invalide refusé sans afficher sa valeur');
r = run(['fetch-zip', T('z')], { SOURCE_REPO: 'a/b', RUN_ID: '123456', ARTIFACT_NAME: 'candidat-edge-production', SOURCE_READ_TOKEN: 'github_pat_MARQ' }); assert.equal(r.code, 1); assert.ok(!r.out.includes('MARQ') && !r.out.includes('a/b')); ok('jeton GitHub de forme invalide refusé sans afficher sa valeur ni le dépôt');
// 5. Contrôle commercial avant le PATCH, avec API de lecture simulée.
const sql = 'select name, sha256 from public.schema_migrations order by name';
const m50 = { name: '0050_v2_race_catalog_event_visuals.sql', sha256: '1'.repeat(64) };
const m56 = { name: '0056_v2_site_audience.sql', sha256: '2'.repeat(64) };
const old50 = { ...m50, sha256: '3'.repeat(64) };
const testToken = 'sbp_' + 't'.repeat(24); // valeur factice, jamais envoyée sur le réseau
const active = [m50, m56];
const migrationPackage = { label: 'paquet', migrations: { rows: active } };
assert.deepEqual(migrationDrift([old50], active), { missing: [m56.name], changed: [m50.name], unapplied: [] });
assert.deepEqual(migrationDrift(active, [m50]), { missing: [], changed: [], unapplied: [m56.name] });
assert.throws(() => migrationDrift([m50, m50], active), /invalide ou dupliquée/);
assert.throws(() => migrationDrift(active, []), /registre vide/);
ok('dérive 0050/0056, doublon, registre vide et migration non appliquée refusés');

const manifestSource = 'export default ' + JSON.stringify(active, null, 2) + ';\nexport const sourceSha = "' + CS + '";\n';
assert.deepEqual(parseMigrationModule(manifestSource, CS), { rows: active, sourceSha: CS });
assert.throws(() => parseMigrationModule(manifestSource, '1'.repeat(40)), /SHA source invalide/);
assert.throws(() => parseMigrationModule(manifestSource + 'console.log("extra");'), /manifeste embarqué/);
ok('manifeste compilé lu comme données et lié au SHA candidat');

const readOnly = async (url, opts) => {
  assert.equal(url, 'https://api.supabase.com/v1/projects/' + ENV.PROJECT_REF + '/database/query/read-only');
  assert.equal(opts.method, 'POST');
  assert.equal(opts.redirect, 'error');
  assert.equal(opts.body, JSON.stringify({ query: sql }));
  return Response.json(active);
};
assert.equal(await assertProductionMigrations([migrationPackage], testToken, readOnly), 2);
await assert.rejects(() => assertProductionMigrations([migrationPackage], testToken, async () => new Response(null, { status: 403 })), /HTTP 403/);
await assert.rejects(() => assertProductionMigrations([migrationPackage], testToken, async () => new Response('invalid')), /illisible/);
await assert.rejects(() => assertProductionMigrations([migrationPackage], undefined, readOnly), /absent ou invalide/);
await assert.rejects(() => assertProductionMigrations([migrationPackage, { label: 'retour', migrations: { rows: [old50] } }], testToken, readOnly), /retour.*0056.*0050/);
ok('requête réellement en lecture seule, backup incompatible et échecs de lecture bloquants');

const m57 = { name: '0057_v2_race_multi_distances.sql', sha256: '4'.repeat(64) };
const pkg57 = { label: 'paquet à publier', migrations: { rows: [...active, m57] } };
await assert.rejects(() => assertProductionMigrations([pkg57], testToken, readOnly), /unapplied.*0057/);
assert.equal(await assertProductionMigrations([pkg57, { label: 'retour', migrations: { rows: active } }], testToken, readOnly, { allowPending: [m57.name] }), 2);
await assert.rejects(() => assertProductionMigrations([pkg57], testToken, readOnly, { allowPending: ['0058_v2_autre.sql'] }), /en attente annoncées absentes/);
await assert.rejects(() => assertProductionMigrations([{ label: 'paquet à publier', migrations: { rows: [m50] } }, { label: 'retour', migrations: { rows: [...active, m57] } }], testToken, readOnly, { allowPending: [m57.name] }), /en attente annoncées absentes/);
const old49 = { name: '0049_v2_old.sql', sha256: '5'.repeat(64) };
await assert.rejects(() => assertProductionMigrations([{ label: 'paquet à publier', migrations: { rows: [old49, ...active] } }], testToken, readOnly, { allowPending: [old49.name] }), /non nouvelles/);
assert.deepEqual(parseAllowedPending(''), []);
assert.deepEqual(parseAllowedPending(' 0057_v2_race_multi_distances.sql '), [m57.name]);
assert.throws(() => parseAllowedPending('0057; drop'), /invalide/);
assert.throws(() => parseAllowedPending('0001_a.sql,0002_b.sql,0003_c.sql,0004_d.sql'), /invalide/);
ok('migration additive en attente admise seulement si annoncée, plus récente que la production et pour le paquet à publier');

const putBody = SRC.slice(SRC.indexOf('async function put('), SRC.indexOf('async function waitFor('));
assert.ok(putBody.indexOf('await checkMigrations(') < putBody.indexOf("mgmt('PATCH'"));
assert.ok(putBody.indexOf('await checkMigrations(') < putBody.indexOf("writeFileSync(marker"));
ok('contrôle commun exécuté avant le marqueur de tentative et le PATCH');

fs.rmSync(tmp, { recursive: true, force: true });
console.log(`1..${n}\n# tests ${n}\n# pass ${n}\n# fail 0`);
