#!/usr/bin/env node
/**
 * Read-only quick scanner for ai-app-compliance-audit.
 * Maps stack, legal routes, .env exposure, and deterministic security/compliance signals.
 * Zero external dependencies. Output: JSON on stdout.
 *
 * Every signal is a HEURISTIC to guide manual inspection — never a verdict by itself.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

export const SCANNER_VERSION = '2.0.0';

const MAX_FILE_BYTES = 512 * 1024;
const MAX_HITS_PER_CATEGORY = 30;
const MAX_LEGAL_ROUTES = 80;

const IGNORED_DIRS = new Set([
  'node_modules', '.git', '.next', '.nuxt', '.svelte-kit', '.output',
  'dist', 'build', 'out', 'coverage', '.venv', 'venv', '__pycache__',
  'vendor', 'target', '.turbo', '.cache', '.vercel', '.netlify',
  '.expo', 'Pods', '.gradle', '.dart_tool',
]);

// Lockfiles are detected by name only (never read): they are often > MAX_FILE_BYTES
// and many use the `.lock` extension.
const LOCKFILE_NAMES = new Set([
  'package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'yarn.lock',
  'bun.lock', 'bun.lockb', 'poetry.lock', 'uv.lock', 'Pipfile.lock',
  'Gemfile.lock', 'composer.lock', 'Cargo.lock', 'go.sum',
]);

const TEXT_EXTENSIONS = new Set([
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx', '.mts', '.cts',
  '.py', '.rb', '.go', '.java', '.kt', '.php', '.cs', '.dart', '.swift',
  '.sql', '.prisma', '.graphql', '.gql',
  '.html', '.htm', '.vue', '.svelte', '.astro',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.conf',
  '.md', '.mdx', '.txt', '.rules', '.sh', '.ps1',
]);

// Files without a (useful) extension that must still be read.
// Note: path.extname('.gitignore') === '' — dotfiles need explicit handling.
const TEXT_FILENAMES = new Set([
  '.gitignore', 'Dockerfile', 'Procfile', 'CODEOWNERS', 'Makefile',
]);

const LEGAL_ROUTE_REGEX = /(?:^|[/._-])(privac\w*|privacidade|termos|terms|cookies?|reembolso|refunds?|cancel(?:ar|amento|lation|-subscription)\w*|billing|assinaturas?|faturamento|sobre|about|contato|contact|cnpj|lgpd|dpo|encarregado|delete-account|excluir-conta|export-data)(?=$|[/._-])/i;

// Order matters: more specific providers first, so labels are correct.
const SECRET_VALUE_PATTERNS = [
  { name: 'Anthropic Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}/g },
  { name: 'OpenRouter Key', regex: /\bsk-or-v1-[A-Za-z0-9]{20,}/g },
  { name: 'OpenAI Key', regex: /\bsk-(?!ant-|or-)(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{20,}/g },
  { name: 'Google/Gemini API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Stripe Live Secret/Restricted Key', regex: /\b[sr]k_live_[0-9A-Za-z]{16,}/g },
  { name: 'Supabase Secret Key', regex: /\bsb_secret_[A-Za-z0-9_-]{16,}/g },
  { name: 'Groq Key', regex: /\bgsk_[A-Za-z0-9]{20,}/g },
  { name: 'SendGrid Key', regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}/g },
  { name: 'Slack Token', regex: /\bxox[abprs]-[A-Za-z0-9-]{10,}/g },
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----/g },
  { name: 'JWT', regex: /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, jwt: true },
];

// Matches NAME = "value" / name: 'value' where NAME contains a secret-ish word,
// including prefixed env-style names (OPENAI_API_KEY, SUPABASE_SERVICE_ROLE_KEY).
const GENERIC_SECRET_ASSIGNMENT = /\b\w*(?:api[_-]?key|secret[_-]?key|service[_-]?role[_-]?key|private[_-]?key|jwt[_-]?secret|client[_-]?secret|access[_-]?token|auth[_-]?token|password|senha)\w*['"]?\s*[:=]\s*['"]([^'"\s]{12,})['"]/gi;

// Applied to the matched VALUE only (never the whole line), so comments such as
// "// latest key" do not hide a real secret.
const PLACEHOLDER_VALUE = /example|placeholder|your[-_]|changeme|change[-_]me|dummy|replace[-_]?me|xxxx|\*\*\*\*|<[^>]+>|\$\{|process\.env|os\.environ|import\.meta\.env/i;

const PUBLIC_ENV_SECRET_REGEX = /\b(?:NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|REACT_APP|VUE_APP|VITE|GATSBY|PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*\b/g;
// Keys that are public by design and only need restriction (domain/app/RLS), not hiding.
const KNOWN_PUBLIC_BY_DESIGN = /FIREBASE_API_KEY|MAPS_API_KEY|RECAPTCHA_SITE|PUBLISHABLE|ANON_KEY|POSTHOG_(?:API_)?KEY|SENTRY_DSN|MAPBOX_(?:ACCESS_)?TOKEN/;

const SQL_STATEMENT = /\bSELECT\b[\s\S]*?\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+["`\w.]+\s+SET\b|\bDELETE\s+FROM\b/i;
// Every template literal is matched (so backtick pairing never drifts); tagged ones are
// then skipped when the tag parametrizes values (Prisma $queryRaw, sql``, etc.).
const TEMPLATE_LITERAL = /`((?:\\[\s\S]|[^`\\])*)`/g;
const SAFE_SQL_TAG_BEFORE = /(?:\$queryRaw|\$executeRaw|\bsql|Prisma\.sql|\bdb\.sql)\s*(?:<[^>]*>)?\s*$/;

export function maskSecret(str) {
  if (!str || str.length <= 8) return '****';
  return `${str.slice(0, 4)}****...****${str.slice(-4)}`;
}

function decodeJwtRole(token) {
  try {
    const payload = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'));
    return typeof payload.role === 'string' ? payload.role : null;
  } catch {
    return null;
  }
}

/** Returns [{ name, value }] of secret-looking values found in a line. */
export function findSecretsInLine(line) {
  const found = [];
  const seen = new Set();
  for (const { name, regex, jwt } of SECRET_VALUE_PATTERNS) {
    regex.lastIndex = 0;
    let m;
    while ((m = regex.exec(line)) !== null) {
      const value = m[0];
      if (seen.has(value) || PLACEHOLDER_VALUE.test(value)) continue;
      let label = name;
      if (jwt) {
        const role = decodeJwtRole(value);
        if (role === 'anon' || role === 'authenticated') continue; // public by design
        if (role === 'service_role') label = 'Supabase service_role JWT';
      }
      seen.add(value);
      found.push({ name: label, value });
    }
  }
  GENERIC_SECRET_ASSIGNMENT.lastIndex = 0;
  let g;
  while ((g = GENERIC_SECRET_ASSIGNMENT.exec(line)) !== null) {
    const value = g[1];
    if ([...seen].some((s) => s.includes(value) || value.includes(s))) continue;
    if (PLACEHOLDER_VALUE.test(value)) continue;
    seen.add(value);
    found.push({ name: 'Generic Hardcoded Secret Assignment', value });
  }
  return found;
}

function sanitizeLine(line) {
  let out = line.trim();
  for (const { value } of findSecretsInLine(out)) {
    out = out.split(value).join(maskSecret(value));
  }
  return out.length > 180 ? `${out.slice(0, 177)}...` : out;
}

/** SQL injection heuristics on a single line. */
export function lineHasSqlInjectionRisk(line) {
  return (
    /\$(?:queryRawUnsafe|executeRawUnsafe)\b/.test(line) ||
    // "SELECT ... FROM t WHERE id = " + id
    /["'][^"']*(?:\bSELECT\b[^"']*\bFROM\b|\bINSERT\s+INTO\b|\bUPDATE\s+\w+\s+SET\b|\bDELETE\s+FROM\b|\bWHERE\b)[^"']*["']\s*\+\s*[A-Za-z_$(]/i.test(line) ||
    // Python f-string / % / .format into execute() or SQLAlchemy text()
    /\.execute\(\s*f["']/i.test(line) ||
    /\.execute\(\s*["'][^"']*["']\s*(?:%|\.format\()/i.test(line) ||
    /\btext\(\s*f["']/.test(line) ||
    // Supabase/PostgREST filters built from interpolation
    /\.(?:or|filter)\(\s*`[^`]*\$\{/.test(line) ||
    // MongoDB server-side JS
    /\$where\b/.test(line)
  );
}

/** Returns 1-based line numbers of untagged template literals that build SQL with ${}. */
export function findSqlTemplateRisks(content) {
  const lines = [];
  TEMPLATE_LITERAL.lastIndex = 0;
  let m;
  while ((m = TEMPLATE_LITERAL.exec(content)) !== null) {
    const body = m[1];
    const before = content.slice(Math.max(0, m.index - 40), m.index);
    if (SAFE_SQL_TAG_BEFORE.test(before)) continue;
    if (body.includes('${') && SQL_STATEMENT.test(body)) {
      lines.push(content.slice(0, m.index).split('\n').length);
    }
  }
  return lines;
}

function isTextCandidate(fileName) {
  if (fileName.startsWith('.env') || TEXT_FILENAMES.has(fileName) || /^LICENSE/i.test(fileName)) {
    return true;
  }
  return TEXT_EXTENSIONS.has(path.extname(fileName).toLowerCase());
}

function walkFiles(rootDir) {
  const files = [];
  const lockfiles = [];
  let skippedLargeOrBinary = 0;

  function recurse(currentDir) {
    let entries;
    try {
      entries = fs.readdirSync(currentDir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (!IGNORED_DIRS.has(entry.name)) recurse(fullPath);
        continue;
      }
      if (!entry.isFile()) continue;

      if (LOCKFILE_NAMES.has(entry.name)) {
        lockfiles.push(fullPath);
        continue;
      }
      if (!isTextCandidate(entry.name)) {
        skippedLargeOrBinary += 1;
        continue;
      }
      try {
        if (fs.statSync(fullPath).size > MAX_FILE_BYTES) {
          skippedLargeOrBinary += 1;
          continue;
        }
        files.push(fullPath);
      } catch {
        skippedLargeOrBinary += 1;
      }
    }
  }

  recurse(rootDir);
  return { files, lockfiles, skippedLargeOrBinary };
}

function detectGitInfo(rootDir) {
  const info = { isGitRepo: false, trackedEnvFiles: [] };
  try {
    execFileSync('git', ['-C', rootDir, 'rev-parse', '--is-inside-work-tree'], {
      stdio: ['ignore', 'pipe', 'ignore'],
    });
    info.isGitRepo = true;
    const tracked = execFileSync('git', ['-C', rootDir, 'ls-files'], {
      encoding: 'utf8',
      stdio: ['ignore', 'pipe', 'ignore'],
      maxBuffer: 64 * 1024 * 1024,
    });
    for (const rel of tracked.split(/\r?\n/)) {
      const trimmed = rel.trim();
      if (!trimmed) continue;
      const base = path.basename(trimmed);
      if (base.startsWith('.env') && !/\.(example|sample|template|dist)$/i.test(base)) {
        info.trackedEnvFiles.push(trimmed);
      }
    }
  } catch {
    // Non-git directory or git unavailable.
  }
  return info;
}

function pushUnique(arr, value) {
  if (!arr.includes(value)) arr.push(value);
}

function detectStackFromPackageJson(pkgPath, rel, stack) {
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const depNames = Object.keys({ ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}) });

    if (pkg.license) stack.packageLicenses.push({ file: rel, license: pkg.license });

    const matchers = [
      ['frameworks', ['next', 'react', 'react-native', 'expo', 'vue', 'nuxt', 'svelte', '@sveltejs/kit', 'astro', 'express', 'fastify', '@nestjs/core', 'hono']],
      ['auth', ['next-auth', '@auth/core', '@clerk/nextjs', '@clerk/clerk-expo', '@supabase/ssr', '@supabase/auth-helpers-nextjs', 'lucia', 'better-auth', 'passport', 'jsonwebtoken', 'jose']],
      ['databasesAndBaas', ['@supabase/supabase-js', 'prisma', '@prisma/client', 'drizzle-orm', 'mongoose', 'firebase', 'firebase-admin', 'pg', 'mysql2', '@planetscale/database', '@neondatabase/serverless', 'convex']],
      ['payments', ['stripe', 'mercadopago', 'asaas', '@lemonsqueezy/lemonsqueezy.js', 'pagarme', 'abacatepay', 'react-native-purchases']],
      ['aiSdks', ['openai', '@anthropic-ai/sdk', '@google/generative-ai', '@google/genai', 'ai', '@ai-sdk/openai', '@ai-sdk/anthropic', '@ai-sdk/google', '@openrouter/ai-sdk-provider', '@mistralai/mistralai', 'cohere-ai', 'ollama', 'langchain', '@langchain/core', 'llamaindex', 'groq-sdk', 'replicate']],
      ['analyticsAndPixels', ['@vercel/analytics', 'posthog-js', 'posthog-node', 'mixpanel-browser', '@sentry/nextjs', 'react-ga4', 'hotjar', '@next/third-parties']],
      ['securityAndRateLimit', ['@upstash/ratelimit', 'express-rate-limit', 'rate-limiter-flexible', 'helmet', 'dompurify', 'isomorphic-dompurify', 'sanitize-html', 'zod', 'valibot', 'joi', 'argon2', 'bcrypt', 'bcryptjs']],
      ['monitoringAndLogging', ['@sentry/nextjs', '@sentry/node', '@sentry/react-native', 'pino', 'winston', 'dd-trace', '@opentelemetry/api']],
    ];

    for (const [bucket, candidates] of matchers) {
      for (const c of candidates) {
        if (depNames.includes(c)) pushUnique(stack[bucket], c);
      }
    }
  } catch {
    // Malformed package.json ignored.
  }
}

function detectPythonDeps(filePath, stack) {
  try {
    const content = fs.readFileSync(filePath, 'utf8').toLowerCase();
    const pyMatchers = [
      ['frameworks', ['fastapi', 'django', 'flask', 'starlette']],
      ['auth', ['pyjwt', 'python-jose', 'passlib', 'argon2-cffi', 'bcrypt', 'authlib']],
      ['databasesAndBaas', ['sqlalchemy', 'prisma', 'supabase', 'firebase-admin', 'psycopg', 'pymongo']],
      ['payments', ['stripe', 'mercadopago']],
      ['aiSdks', ['openai', 'anthropic', 'google-genai', 'google-generativeai', 'langchain', 'llama-index', 'litellm', 'mistralai', 'cohere', 'groq', 'ollama']],
      ['securityAndRateLimit', ['slowapi', 'pydantic', 'bleach']],
      ['monitoringAndLogging', ['sentry-sdk', 'structlog', 'loguru']],
    ];
    for (const [bucket, candidates] of pyMatchers) {
      for (const c of candidates) {
        if (new RegExp(`(^|[^a-z0-9_-])${c.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}([^a-z0-9_-]|$)`, 'm').test(content)) {
          pushUnique(stack[bucket], c);
        }
      }
    }
  } catch {
    // Ignore read errors.
  }
}

function normalizeTableName(raw) {
  const name = raw.replace(/["`]/g, '').toLowerCase();
  return name.startsWith('public.') ? name.slice('public.'.length) : name;
}

export function scan(targetDirArg) {
  const targetDir = path.resolve(targetDirArg || process.cwd());
  if (!fs.existsSync(targetDir)) {
    throw new Error(`Target directory not found: ${targetDir}`);
  }

  const { files, lockfiles, skippedLargeOrBinary } = walkFiles(targetDir);
  const gitInfo = detectGitInfo(targetDir);
  const toRel = (p) => path.relative(targetDir, p).replace(/\\/g, '/');

  const stack = {
    frameworks: [],
    auth: [],
    databasesAndBaas: [],
    payments: [],
    aiSdks: [],
    analyticsAndPixels: [],
    securityAndRateLimit: [],
    monitoringAndLogging: [],
    lockfiles: lockfiles.map(toRel),
    ciAndGovernanceFiles: [],
    middlewareOrProxyFiles: [],
    packageLicenses: [],
    licenseFiles: [],
  };

  const envAndGit = {
    isGitRepo: gitInfo.isGitRepo,
    envFilesFound: [],
    gitignoreMentionsEnv: false,
    trackedEnvFiles: gitInfo.trackedEnvFiles,
  };

  const legalRoutesAndPages = [];
  let legalRoutesTotal = 0;

  const signals = {
    potentialSecrets: [],
    publicEnvSecretNames: [],
    publicEnvKnownPublicKeys: [],
    sqlInjectionRisks: [],
    xssRisks: [],
    weakCryptoOrTlsBypass: [],
    permissiveCors: [],
    unsafeLogging: [],
    analyticsScriptsInCode: [],
    rateLimitSignals: [],
    securityHeaderSignals: [],
    hardcodedTestimonialSignals: [],
    aiCallSites: [],
    aiToolDefinitions: [],
    ssrfRisks: [],
    fileUploadSignals: [],
    minorsAndAgeSignals: [],
    supabaseRlsSummary: {
      tablesWithoutRlsInRepo: [],
      serviceRoleReferences: [],
    },
    firebaseRulesSummary: {
      ruleFiles: [],
      permissiveRules: [],
    },
  };

  // Totals per category, so truncation at MAX_HITS_PER_CATEGORY is never silent.
  const signalTotals = {};
  function addHit(category, bucket, file, line, detail) {
    signalTotals[category] = (signalTotals[category] || 0) + 1;
    if (bucket.length < MAX_HITS_PER_CATEGORY) bucket.push({ file, line, detail });
  }

  const createdTables = new Map(); // name -> {file, line}
  const rlsTables = new Set();

  for (const fullPath of files) {
    const rel = toRel(fullPath);
    const base = path.basename(fullPath);

    if (base === 'package.json') {
      detectStackFromPackageJson(fullPath, rel, stack);
    } else if (/^(requirements.*\.txt|pyproject\.toml|Pipfile)$/i.test(base)) {
      detectPythonDeps(fullPath, stack);
    }

    if (/^LICENSE/i.test(base)) stack.licenseFiles.push(rel);

    if (
      rel.startsWith('.github/workflows/') ||
      base === '.gitlab-ci.yml' ||
      base === 'dependabot.yml' ||
      /^renovate\.json5?$/.test(base) ||
      base === 'CODEOWNERS' ||
      base === 'SECURITY.md' ||
      base === 'security.txt' ||
      /^pull_request_template\.md$/i.test(base)
    ) {
      stack.ciAndGovernanceFiles.push(rel);
    }

    if (/^(middleware|proxy)\.(?:[cm]?[jt]s)$/.test(base)) {
      stack.middlewareOrProxyFiles.push(rel);
    }

    if (base.startsWith('.env')) {
      // Never read .env contents (avoid handling real secrets); presence + git tracking is enough.
      envAndGit.envFilesFound.push(rel);
      continue;
    }

    if (LEGAL_ROUTE_REGEX.test(rel) && !/\.(test|spec)\./i.test(rel)) {
      legalRoutesTotal += 1;
      if (legalRoutesAndPages.length < MAX_LEGAL_ROUTES) legalRoutesAndPages.push(rel);
    }

    let content;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch {
      continue;
    }

    if (base === '.gitignore') {
      if (/^\s*\/?\*?\.env/m.test(content)) envAndGit.gitignoreMentionsEnv = true;
      continue;
    }

    const lines = content.split(/\r?\n/);
    const isDoc = /\.(md|mdx|txt)$/i.test(base);
    const isCode = !isDoc && !/\.(json|ya?ml|toml|ini|conf)$/i.test(base);

    // Supabase RLS: collected across ALL .sql files (tables are often created
    // in one migration and get RLS enabled in another).
    if (rel.endsWith('.sql')) {
      lines.forEach((line, idx) => {
        for (const m of line.matchAll(/\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?([\w."]+)/gi)) {
          const name = normalizeTableName(m[1]);
          if (!createdTables.has(name)) createdTables.set(name, { file: rel, line: idx + 1 });
        }
      });
      for (const m of content.matchAll(/\balter\s+table\s+(?:only\s+)?(?:if\s+exists\s+)?([\w."]+)\s+enable\s+row\s+level\s+security/gi)) {
        rlsTables.add(normalizeTableName(m[1]));
      }
    }

    if (base === 'firestore.rules' || base === 'storage.rules' || base === 'database.rules.json') {
      signals.firebaseRulesSummary.ruleFiles.push(rel);
      lines.forEach((line, idx) => {
        if (
          /allow\s+[\w,\s]+:\s*if\s+true\b/i.test(line) ||
          /allow\s+[\w,\s]+;\s*$/i.test(line) || // `allow read, write;` with no condition
          /request\.time\s*<\s*timestamp\.date\(/i.test(line) || // "test mode" rule
          /"\.(?:read|write)"\s*:\s*true/.test(line)
        ) {
          addHit('firebasePermissiveRules', signals.firebaseRulesSummary.permissiveRules, rel, idx + 1, line.trim());
        }
      });
    }

    if (isCode && /\.(?:[cm]?[jt]sx?|vue|svelte|astro)$/.test(base)) {
      for (const lineNo of findSqlTemplateRisks(content)) {
        addHit('sqlInjectionRisks', signals.sqlInjectionRisks, rel, lineNo, `[template literal com SQL + \${}] ${lines[lineNo - 1].trim().slice(0, 140)}`);
      }
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;
      const trimmed = line.trim();
      if (!trimmed) continue;

      for (const { name } of findSecretsInLine(line)) {
        addHit('potentialSecrets', signals.potentialSecrets, rel, lineNo, `[${name}] ${sanitizeLine(line)}`);
      }

      PUBLIC_ENV_SECRET_REGEX.lastIndex = 0;
      const pubMatch = line.match(PUBLIC_ENV_SECRET_REGEX);
      if (pubMatch) {
        const unique = [...new Set(pubMatch)];
        const risky = unique.filter((n) => !KNOWN_PUBLIC_BY_DESIGN.test(n));
        const publicByDesign = unique.filter((n) => KNOWN_PUBLIC_BY_DESIGN.test(n));
        if (risky.length) addHit('publicEnvSecretNames', signals.publicEnvSecretNames, rel, lineNo, risky.join(', '));
        if (publicByDesign.length) addHit('publicEnvKnownPublicKeys', signals.publicEnvKnownPublicKeys, rel, lineNo, publicByDesign.join(', '));
      }

      if (isDoc) continue;

      if (/service_role|SERVICE_ROLE_KEY|sb_secret_/i.test(line)) {
        addHit('serviceRoleReferences', signals.supabaseRlsSummary.serviceRoleReferences, rel, lineNo, sanitizeLine(line));
      }

      if (isCode && lineHasSqlInjectionRisk(line)) {
        addHit('sqlInjectionRisks', signals.sqlInjectionRisks, rel, lineNo, trimmed.slice(0, 160));
      }

      if (/dangerouslySetInnerHTML|\.(?:inner|outer)HTML\s*=|v-html\s*=|\{@html\b|document\.write\(|\beval\(|new Function\(/.test(line)) {
        addHit('xssRisks', signals.xssRisks, rel, lineNo, trimmed.slice(0, 160));
      }

      if (/NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|createHash\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\(|\bcurl\s+(?:-k|--insecure)\b/i.test(line)) {
        addHit('weakCryptoOrTlsBypass', signals.weakCryptoOrTlsBypass, rel, lineNo, trimmed.slice(0, 160));
      }

      if (/Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|origin\s*:\s*true\b|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i.test(line)) {
        addHit('permissiveCors', signals.permissiveCors, rel, lineNo, trimmed.slice(0, 160));
      }

      if (
        /(?:console\.(?:log|info|warn|error|debug)|logger\.(?:info|debug|warn|error|log)|log\.(?:info|debug)|print\()/i.test(line) &&
        /\b(?:password|senha|secret|token|authorization|cookie|cpf|creditCard|cardNumber|req\.body|request\.body|prompt|messages)\b/i.test(line)
      ) {
        addHit('unsafeLogging', signals.unsafeLogging, rel, lineNo, sanitizeLine(line).slice(0, 160));
      }

      if (/gtag\(|googletagmanager|GoogleAnalytics|GoogleTagManager|fbq\(|connect\.facebook\.net|hotjar|clarity\.ms|posthog\.init|mixpanel\.init|ttq\.load|snaptr\(/i.test(line)) {
        addHit('analyticsScriptsInCode', signals.analyticsScriptsInCode, rel, lineNo, trimmed.slice(0, 160));
      }

      if (/ratelimit|rate[-_]?limit|slowapi|throttle/i.test(line)) {
        addHit('rateLimitSignals', signals.rateLimitSignals, rel, lineNo, trimmed.slice(0, 120));
      }
      if (/Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options|frame-ancestors/i.test(line)) {
        addHit('securityHeaderSignals', signals.securityHeaderSignals, rel, lineNo, trimmed.slice(0, 120));
      }

      if (
        /(?:testimonials|depoimentos|reviews|avaliacoes)\s*[:=]\s*\[/i.test(line) ||
        /(?:João Silva|Maria Oliveira|Carlos Souza|Ana Costa|Sarah Johnson|John Doe|Jane Doe)/i.test(line)
      ) {
        addHit('hardcodedTestimonialSignals', signals.hardcodedTestimonialSignals, rel, lineNo, trimmed.slice(0, 160));
      }

      // --- AI / LLM specific (items 41–42) ---
      if (/\b(?:chat\.completions\.create|responses\.create|messages\.create|generateText|streamText|generateObject|streamObject|generateContent(?:Stream)?|ChatOpenAI|ChatAnthropic|ChatGoogleGenerativeAI|litellm\.completion)\b/.test(line)) {
        addHit('aiCallSites', signals.aiCallSites, rel, lineNo, trimmed.slice(0, 160));
      }
      if (/\btools\s*:\s*[[{]|\btool_choice\b|\bfunction_call\b|\btool\(\s*\{|\bdynamicTool\b|\bbind_tools\b|@tool\b|\bfunctionDeclarations\b/.test(line)) {
        addHit('aiToolDefinitions', signals.aiToolDefinitions, rel, lineNo, trimmed.slice(0, 160));
      }

      // SSRF: outbound request whose URL comes straight from user input.
      if (/\b(?:fetch|axios(?:\.(?:get|post|request))?|got|ky|http\.get|https\.get|requests\.(?:get|post)|httpx\.(?:get|post)|urlopen)\(\s*(?:req\.(?:body|query|params)|request\.(?:body|query|args|json|form)|(?:\w+\.)?searchParams\.get\(|formData\.get\(|body\.\w*url|input\.\w*url|args\.\w*url|params\.\w*url)/i.test(line)) {
        addHit('ssrfRisks', signals.ssrfRisks, rel, lineNo, trimmed.slice(0, 160));
      }

      if (/\bmulter\(|\bformidable\b|\bbusboy\b|\bUploadFile\b|\.upload\(|createSignedUploadUrl|PutObjectCommand|\bputObject\(|\buploadBytes(?:Resumable)?\(|createBucket\([^)]*public\s*:\s*true/i.test(line)) {
        addHit('fileUploadSignals', signals.fileUploadSignals, rel, lineNo, trimmed.slice(0, 160));
      }

      // Minors / age (item 43 — ECA Digital).
      if (/\b(?:data_?nascimento|dataNascimento|birth_?date|birthDate|birthday|date_of_birth|dob|age_?gate|ageGate|age_?verification|ageVerification|verificacao_?idade|menor(?:es)? de idade|parental|controle_?parental|responsavel_?legal|criancas?|crianças?|adolescentes?|alunos?|students?|kids)\b/i.test(line)) {
        addHit('minorsAndAgeSignals', signals.minorsAndAgeSignals, rel, lineNo, trimmed.slice(0, 160));
      }
    }
  }

  for (const [name, loc] of createdTables) {
    if (!rlsTables.has(name) && !name.includes('.')) {
      signals.supabaseRlsSummary.tablesWithoutRlsInRepo.push({ table: name, ...loc });
    }
  }

  const truncatedCategories = Object.entries(signalTotals)
    .filter(([, total]) => total > MAX_HITS_PER_CATEGORY)
    .map(([category, total]) => ({ category, total, shown: MAX_HITS_PER_CATEGORY }));
  if (legalRoutesTotal > MAX_LEGAL_ROUTES) {
    truncatedCategories.push({ category: 'legalRoutesAndPages', total: legalRoutesTotal, shown: MAX_LEGAL_ROUTES });
  }

  return {
    meta: {
      scannerVersion: SCANNER_VERSION,
      targetDir,
      scannedFiles: files.length,
      skippedLargeOrBinary,
      generatedAt: new Date().toISOString(),
      signalTotals,
      truncatedCategories,
      note: 'Sinais heurísticos para guiar a inspeção manual. Nenhum sinal é veredito; ausência de sinal não prova ausência de risco.',
    },
    stack,
    envAndGit,
    legalRoutesAndPages,
    signals,
  };
}

const isMain = process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href;
if (isMain) {
  try {
    console.log(JSON.stringify(scan(process.argv[2]), null, 2));
  } catch (err) {
    console.error(JSON.stringify({ error: err.message }));
    process.exit(1);
  }
}
