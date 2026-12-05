// Run with: node --test tests/
// Fixtures are generated at runtime in a temp dir so that no secret-looking
// strings are committed to the repository (avoids GitHub push protection noise).

import { test, before, after } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import {
  scan,
  findSecretsInLine,
  lineHasSqlInjectionRisk,
  findSqlTemplateRisks,
  maskSecret,
} from '../skills/ai-app-compliance-audit/scripts/quick-scan.mjs';

const b64url = (obj) => Buffer.from(JSON.stringify(obj)).toString('base64url');
const fakeJwt = (role) => `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ role, iss: 'supabase' })}.${'s'.repeat(32)}`;

const FAKE = {
  openai: 'sk-' + 'proj-' + 'A1b2C3d4'.repeat(4),
  anthropic: 'sk-' + 'ant-' + 'api03-' + 'Z9y8X7w6'.repeat(4),
  serviceRoleJwt: fakeJwt('service_role'),
  anonJwt: fakeJwt('anon'),
  sbSecret: 'sb_' + 'secret_' + 'Q1w2E3r4T5y6U7i8O9p0',
};

let dir;

function write(rel, content) {
  const full = path.join(dir, rel);
  fs.mkdirSync(path.dirname(full), { recursive: true });
  fs.writeFileSync(full, content);
}

before(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-fixture-'));
  execFileSync('git', ['init', '-q', dir]);

  write('.gitignore', '/.env*\nnode_modules\n');
  write('.github/CODEOWNERS', '* @owner\n');
  write('yarn.lock', '# yarn lockfile v1\n');
  write('poetry.lock', '[[package]]\n');
  write('package-lock.json', `{"x":"${'a'.repeat(600 * 1024)}"}`); // > 512 KB
  write('package.json', JSON.stringify({ license: 'MIT', dependencies: { next: '16.0.0', openai: '5.0.0' } }));
  write('src/proxy.ts', 'export function proxy() {}\n');
  write('.env.local', `OPENAI_API_KEY=${FAKE.openai}\n`);

  write('src/db.ts', [
    "const q1 = `SELECT * FROM users WHERE name = '${name}'`;",
    'const q2 = "SELECT * FROM users WHERE id = " + id;',
    'const safe = await prisma.$queryRaw`SELECT * FROM u WHERE id = ${id}`;',
    'const q3 = `',
    '  SELECT * FROM orders',
    '  WHERE user_id = ${userId}',
    '`;',
    'const prompt = `Please update the summary for ${user}`;',
  ].join('\n'));

  write('src/keys.ts', [
    `const k = "${FAKE.openai}"; // latest key`,
    `const SUPABASE_SERVICE_ROLE_KEY = "${FAKE.serviceRoleJwt}";`,
    `const anon = "${FAKE.anonJwt}";`,
    `const a = "${FAKE.anthropic}";`,
    'const s = process.env.EXPO_PUBLIC_OPENAI_API_KEY;',
    'const f = process.env.NEXT_PUBLIC_FIREBASE_API_KEY;',
    'const placeholder = "sk-proj-your-key-here-xxxxxxxxxxxxxxxx";',
  ].join('\n'));

  write('src/ai.ts', [
    'const r = await openai.chat.completions.create({ model, messages, tools: [searchTool] });',
    'const page = await fetch(req.body.url);',
  ].join('\n'));

  write('supabase/migrations/001_init.sql', 'create table public.profiles (id uuid);\ncreate table public.logs (id uuid);\n');
  write('supabase/migrations/002_rls.sql', 'alter table public.profiles enable row level security;\n');
  write('firestore.rules', 'match /{doc=**} {\n  allow read, write: if request.time < timestamp.date(2030, 1, 1);\n}\n');
});

after(() => {
  fs.rmSync(dir, { recursive: true, force: true });
});

test('detects lockfiles by name, including large and .lock files', () => {
  const r = scan(dir);
  for (const f of ['yarn.lock', 'poetry.lock', 'package-lock.json']) {
    assert.ok(r.stack.lockfiles.includes(f), `missing lockfile ${f}`);
  }
});

test('reads dotfiles and extensionless governance files', () => {
  const r = scan(dir);
  assert.equal(r.envAndGit.gitignoreMentionsEnv, true);
  assert.ok(r.stack.ciAndGovernanceFiles.includes('.github/CODEOWNERS'));
  assert.ok(r.envAndGit.envFilesFound.includes('.env.local'));
  assert.ok(r.stack.middlewareOrProxyFiles.includes('src/proxy.ts'));
});

test('never prints raw secret values', () => {
  const out = JSON.stringify(scan(dir));
  for (const value of [FAKE.openai, FAKE.serviceRoleJwt, FAKE.anthropic]) {
    assert.ok(!out.includes(value), 'raw secret leaked into output');
  }
});

test('secret detection: value-based filtering, JWT roles, provider labels', () => {
  assert.equal(findSecretsInLine(`const k = "${FAKE.openai}"; // latest key`).length, 1);
  const sr = findSecretsInLine(`const SUPABASE_SERVICE_ROLE_KEY = "${FAKE.serviceRoleJwt}";`);
  assert.equal(sr.length, 1);
  assert.equal(sr[0].name, 'Supabase service_role JWT');
  assert.equal(findSecretsInLine(`const anon = "${FAKE.anonJwt}";`).length, 0);
  const ant = findSecretsInLine(`const a = "${FAKE.anthropic}";`);
  assert.deepEqual(ant.map((x) => x.name), ['Anthropic Key']);
  assert.equal(findSecretsInLine(`x = "${FAKE.sbSecret}"`)[0].name, 'Supabase Secret Key');
  assert.equal(findSecretsInLine('const placeholder = "sk-proj-your-key-here-xxxxxxxxxxxxxxxx";').length, 0);
  assert.equal(maskSecret('abcdefghijkl'), 'abcd****...****ijkl');
});

test('public env vars: risky vs public-by-design', () => {
  const r = scan(dir);
  assert.ok(r.signals.publicEnvSecretNames.some((h) => h.detail.includes('EXPO_PUBLIC_OPENAI_API_KEY')));
  assert.ok(!r.signals.publicEnvSecretNames.some((h) => h.detail.includes('FIREBASE_API_KEY')));
  assert.ok(r.signals.publicEnvKnownPublicKeys.some((h) => h.detail.includes('NEXT_PUBLIC_FIREBASE_API_KEY')));
});

test('SQL injection: quoted interpolation, concatenation, multiline; ignores safe tags and prompts', () => {
  assert.equal(lineHasSqlInjectionRisk('const q2 = "SELECT * FROM users WHERE id = " + id;'), true);
  assert.equal(lineHasSqlInjectionRisk('cursor.execute(f"SELECT * FROM t WHERE id = {x}")'), true);
  assert.equal(lineHasSqlInjectionRisk('cursor.execute("SELECT * FROM t WHERE id = %s" % x)'), true);
  assert.equal(lineHasSqlInjectionRisk('cursor.execute("SELECT * FROM t WHERE id = %s", (x,))'), false);

  const content = fs.readFileSync(path.join(dir, 'src/db.ts'), 'utf8');
  assert.deepEqual(findSqlTemplateRisks(content), [1, 4]);

  const r = scan(dir);
  const lines = r.signals.sqlInjectionRisks.filter((h) => h.file === 'src/db.ts').map((h) => h.line).sort();
  assert.deepEqual(lines, [1, 2, 4]);
});

test('Supabase RLS is resolved across migration files', () => {
  const r = scan(dir);
  const tables = r.signals.supabaseRlsSummary.tablesWithoutRlsInRepo.map((t) => t.table);
  assert.deepEqual(tables, ['logs']);
});

test('Firebase test-mode rule is flagged', () => {
  const r = scan(dir);
  assert.equal(r.signals.firebaseRulesSummary.permissiveRules.length, 1);
});

test('AI call sites, tool definitions and SSRF signals', () => {
  const r = scan(dir);
  assert.equal(r.signals.aiCallSites.length, 1);
  assert.equal(r.signals.aiToolDefinitions.length, 1);
  assert.equal(r.signals.ssrfRisks.length, 1);
  assert.ok(r.stack.aiSdks.includes('openai'));
});

test('truncation is reported instead of silent', () => {
  const big = fs.mkdtempSync(path.join(os.tmpdir(), 'qs-trunc-'));
  try {
    fs.writeFileSync(path.join(big, 'a.js'), Array.from({ length: 40 }, () => 'el.innerHTML = x;').join('\n'));
    const r = scan(big);
    assert.equal(r.signals.xssRisks.length, 30);
    assert.deepEqual(r.meta.truncatedCategories, [{ category: 'xssRisks', total: 40, shown: 30 }]);
  } finally {
    fs.rmSync(big, { recursive: true, force: true });
  }
});
