import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import zlib from 'node:zlib';

// Doit rester IDENTIQUE à l'image utilisée pour construire le paquet (précontrôle, workflow v2-precontrole-edge-production.yml,
// EXPECTED_IMAGE_DIGEST) : "unbundle" avec une autre version de l'image peut échouer à relire un ESZIP valide, même sans aucun
// problème réel de migrations. Lu depuis l'environnement pour éviter que les deux pins divergent à nouveau ; repli sur
// l'ancienne valeur codée en dur si la variable n'est pas fournie (compatibilité).
const RUNTIME = process.env.MIGRATIONS_RUNTIME_IMAGE || 'public.ecr.aws/supabase/edge-runtime@sha256:983aae7961cf5bded37453013831f4764cd00c91c3cde2eb330b8287fa6f7cc3';
const READ_ONLY = 'https://api.supabase.com/v1/projects/akkgynlwkzwkucfkzouv/database/query/read-only';
const SELECT_MIGRATIONS = 'select name, sha256 from public.schema_migrations order by name';
const MAX_ESZIP_BYTES = 64_000_000;

function stop(reason) {
  throw new MigrationCheckError(reason);
}

export class MigrationCheckError extends Error {}

function indexMigrations(rows) {
  if (!Array.isArray(rows) || !rows.length || rows.length > 2000) stop('registre vide ou illisible');
  const migrations = new Map();
  for (const row of rows) {
    if (typeof row?.name !== 'string' || !/^\d{4}_[a-z0-9_]+\.sql$/.test(row.name) ||
        typeof row.sha256 !== 'string' || !/^[0-9a-f]{64}$/.test(row.sha256) || migrations.has(row.name)) {
      stop('migration invalide ou dupliquée');
    }
    migrations.set(row.name, row.sha256);
  }
  return migrations;
}

export function migrationDrift(bundleRows, registryRows) {
  const bundle = indexMigrations(bundleRows);
  const registry = indexMigrations(registryRows);
  return {
    missing: [...registry.keys()].filter(name => !bundle.has(name)),
    changed: [...bundle.keys()].filter(name => registry.has(name) && registry.get(name) !== bundle.get(name)),
    unapplied: [...bundle.keys()].filter(name => !registry.has(name)),
  };
}

export function parseMigrationModule(source, expectedSource) {
  const match = /^\s*export default (\[[\s\S]*?\])(?: as const)?;\s*export const sourceSha = "([0-9a-f]{40})";\s*$/.exec(source);
  if (!match || (expectedSource && match[2] !== expectedSource)) stop('manifeste embarqué ou SHA source invalide');
  let rows;
  try { rows = JSON.parse(match[1]); } catch { stop('JSON du manifeste embarqué illisible'); }
  indexMigrations(rows);
  return { rows, sourceSha: match[2] };
}

function readExtractedFile(root, relativePath) {
  const file = path.join(root, ...relativePath.split('/'));
  if (!fs.lstatSync(file).isFile() || !fs.realpathSync(file).startsWith(fs.realpathSync(root) + path.sep) ||
      fs.statSync(file).size > 512_000) stop('fichier du paquet inattendu');
  return fs.readFileSync(file, 'utf8');
}

export function readBundleMigrations(ezbr, expectedSource) {
  if (ezbr.subarray(0, 4).toString('ascii') !== 'EZBR') stop('signature EZBR absente');
  const scratch = fs.mkdtempSync(path.join(os.tmpdir(), 'edge-migrations-'));
  try {
    const input = fs.mkdtempSync(path.join(scratch, 'input-'));
    const output = fs.mkdtempSync(path.join(scratch, 'output-'));
    // L'utilisateur interne à l'image (non root) a besoin d'écrire dans ce dossier temporaire monté depuis l'hôte ;
    // sans ce droit, "unbundle" échoue par un panic Rust trompeur ("File does not exist", cause réelle : Permission denied).
    // Dossier de travail local et éphémère seulement (supprimé juste après, bloc finally) : aucune donnée sensible dedans.
    fs.chmodSync(output, 0o777);
    fs.writeFileSync(path.join(input, 'package.eszip'), zlib.brotliDecompressSync(
      ezbr.subarray(4), { maxOutputLength: MAX_ESZIP_BYTES },
    ));
    // Image tirée d'abord, séparément : le réseau est coupé pour le conteneur d'extraction (ci-dessous), jamais pour ce tirage.
    // 11/12 : public.ecr.aws refuse parfois le tirage (toomanyrequests). Repli sur Docker Hub avec la MÊME empreinte (digest) :
    // l'image est identique octet pour octet, seul le registre change.
    let image = RUNTIME;
    let pull = spawnSync('docker', ['pull', image], { encoding: 'utf8', timeout: 180_000 });
    if (pull.status !== 0 && /^public\.ecr\.aws\/supabase\/edge-runtime@sha256:[0-9a-f]{64}$/.test(RUNTIME)) {
      image = 'docker.io/' + RUNTIME.slice('public.ecr.aws/'.length);
      pull = spawnSync('docker', ['pull', image], { encoding: 'utf8', timeout: 180_000 });
    }
    if (pull.status !== 0) stop('extraction du paquet Edge en échec, image introuvable (' + String(pull.stderr || pull.stdout || pull.error || '').trim().replace(/\s+/g, ' ').slice(0, 200) + ')');
    // chmod 777 seul n'a pas suffi en conditions réelles (même panic ensuite) : le conteneur tourne maintenant explicitement
    // sous l'UID/GID de cet hôte (celui qui a créé et possède ces dossiers), ce qui lève toute ambiguïté de permission,
    // au lieu de compter sur l'utilisateur interne par défaut de l'image à pouvoir écrire dans un montage externe.
    const uid = typeof process.getuid === 'function' ? process.getuid() : null;
    const gid = typeof process.getgid === 'function' ? process.getgid() : null;
    const userArgs = uid !== null && gid !== null ? ['--user', uid + ':' + gid] : [];
    const result = spawnSync('docker', [
      'run', '--rm', '--network', 'none', '--cap-drop', 'ALL', '--security-opt', 'no-new-privileges', ...userArgs,
      '--mount', 'type=bind,source=' + input + ',target=/input,readonly',
      '--mount', 'type=bind,source=' + output + ',target=/output',
      image, 'unbundle', '--eszip', '/input/package.eszip', '--output', '/output',
    ], { encoding: 'utf8', timeout: 180_000 });
    if (result.status !== 0) stop('extraction du paquet Edge en échec (' + String(result.stderr || result.stdout || result.error || '').trim().replace(/\s+/g, ' ').slice(0, 200) + ')');

    const layouts = [
      { entry: 'supabase/pacehood-api/index.ts', from: '../../migrations.ts', manifest: 'migrations.ts' },
      { entry: 'supabase/functions/pacehood-api/index.ts', from: '../../migrations.ts', manifest: 'supabase/migrations.ts' },
      { entry: 'supabase/functions/pacehood-api/index.ts', from: './migrations.ts', manifest: 'supabase/functions/pacehood-api/migrations.ts' },
      { entry: 'index.ts', from: './migrations.ts', manifest: 'migrations.ts' },
    ];
    const valid = layouts.filter(layout => {
      if (!fs.existsSync(path.join(output, layout.entry))) return false;
      const code = readExtractedFile(output, layout.entry);
      const imports = Array.from(code.matchAll(/\bimport\s+\w+\s*,\s*\{\s*sourceSha\s*\}\s+from\s+["']([^"']+)["']/g));
      return imports.length === 1 && imports[0][1] === layout.from;
    });
    if (valid.length !== 1) stop('point d’entrée ou import du manifeste non reconnu');
    return parseMigrationModule(readExtractedFile(output, valid[0].manifest), expectedSource);
  } catch (error) {
    if (error instanceof MigrationCheckError) throw error;
    stop('archive ou fichiers du manifeste illisibles');
  } finally {
    fs.rmSync(scratch, { recursive: true, force: true });
  }
}

/** Migrations additives en attente admises pour le paquet à publier seulement : liste explicite fournie à chaque envoi
 *  (entrée du workflow), jamais déduite. Le code du paquet doit démarrer sans elles (PENDING_ADDITIVE_MIGRATIONS) ;
 *  le paquet de retour reste strict. Une migration admise doit être plus récente que toute la base de production. */
export function parseAllowedPending(raw) {
  const names = String(raw ?? '').split(',').map(s => s.trim()).filter(Boolean);
  if (names.length > 3 || names.some(n => !/^\d{4}_[a-z0-9_]+\.sql$/.test(n))) stop('liste des migrations en attente invalide');
  return names;
}

export async function assertProductionMigrations(bundles, token, fetchFn = fetch, { allowPending = [] } = {}) {
  if (!/^sbp_[A-Za-z0-9_-]{20,}$/.test(token ?? '')) stop('jeton de lecture des migrations absent ou invalide');
  let response;
  try {
    response = await fetchFn(READ_ONLY, {
      method: 'POST',
      headers: { Authorization: 'Bearer ' + token, 'Content-Type': 'application/json' },
      body: JSON.stringify({ query: SELECT_MIGRATIONS }),
      redirect: 'error',
      signal: AbortSignal.timeout(20_000),
    });
  } catch { stop('registre de production injoignable'); }
  if (!response.ok) stop('registre de production HTTP ' + response.status);
  let rows;
  try { rows = await response.json(); } catch { stop('réponse du registre illisible'); }
  const newest = rows.map(r => r?.name).filter(n => typeof n === 'string').sort().pop() ?? '';
  for (const [index, { label, migrations }] of bundles.entries()) {
    const drift = migrationDrift(migrations.rows, rows);
    if (index === 0 && allowPending.length) {
      const allowed = drift.unapplied.filter(n => allowPending.includes(n) && n > newest);
      if (allowed.length !== allowPending.length) stop(label + ' migrations en attente annoncées absentes ou non nouvelles ' + JSON.stringify({ allowPending, unapplied: drift.unapplied }));
      drift.unapplied = drift.unapplied.filter(n => !allowed.includes(n));
    }
    if (Object.values(drift).some(names => names.length)) {
      stop(label + ' ' + JSON.stringify(drift));
    }
  }
  return rows.length;
}
