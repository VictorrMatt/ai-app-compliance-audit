#!/usr/bin/env node
/**
 * Read-only quick scanner for ai-app-compliance-audit.
 * Maps stack, legal routes, .env exposure, and deterministic security/compliance signals.
 * Zero external dependencies.
 */

import fs from 'node:fs';
import path from 'node:path';
import { execFileSync } from 'node:child_process';

const MAX_FILE_BYTES = 512 * 1024;
const MAX_HITS_PER_CATEGORY = 30;

const IGNORED_DIRS = new Set([
  'node_modules',
  '.git',
  '.next',
  '.nuxt',
  '.svelte-kit',
  'dist',
  'build',
  'out',
  'coverage',
  '.venv',
  'venv',
  '__pycache__',
  'vendor',
  'target',
  '.turbo',
  '.cache',
  '.vercel',
  '.netlify',
]);

const TEXT_EXTENSIONS = new Set([
  '.js', '.jsx', '.mjs', '.cjs', '.ts', '.tsx',
  '.py', '.rb', '.go', '.java', '.kt', '.php', '.cs',
  '.sql', '.prisma', '.graphql', '.gql',
  '.html', '.htm', '.vue', '.svelte', '.astro',
  '.json', '.yaml', '.yml', '.toml', '.ini', '.conf',
  '.md', '.mdx', '.txt', '.rules', '.sh', '.ps1',
]);

const LEGAL_ROUTE_REGEX = /(privac|privacidade|termos|terms|cookie|reembolso|refund|cancel|billing|assinatura|faturamento|sobre|about|contato|contact|cnpj|lgpd|delete-account|excluir-conta|export-data)/i;

const SECRET_VALUE_PATTERNS = [
  { name: 'OpenAI Key', regex: /\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: 'Anthropic Key', regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { name: 'Google/Gemini API Key', regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Stripe Live Secret/Restricted Key', regex: /\b[sr]k_live_[0-9A-Za-z]{16,}\b/g },
  { name: 'GitHub Token', regex: /\bgh[pousr]_[A-Za-z0-9]{20,}\b/g },
  { name: 'AWS Access Key ID', regex: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Private Key Header', regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g },
  {
    name: 'Generic Hardcoded Secret Assignment',
    regex: /\b(?:api[_-]?key|secret[_-]?key|service[_-]?role[_-]?key|private[_-]?key|jwt[_-]?secret|client[_-]?secret)\b\s*[:=]\s*['"][^'"\s]{12,}['"]/gi,
  },
];

const PUBLIC_SECRET_ENV_REGEX = /\b(?:NEXT_PUBLIC|VITE|REACT_APP|NUXT_PUBLIC|PUBLIC)_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE|PRIVATE_KEY|API_KEY|TOKEN|PASSWORD)[A-Z0-9_]*\b/g;

function maskSecret(str) {
  if (!str || str.length <= 8) return '****';
  return `${str.slice(0, 4)}****...****${str.slice(-4)}`;
}

function sanitizeLineSecrets(line) {
  let out = line.trim();
  for (const { regex } of SECRET_VALUE_PATTERNS) {
    out = out.replace(regex, (m) => {
      const eqIdx = m.search(/[:=]/);
      if (eqIdx !== -1) {
        return `${m.slice(0, eqIdx + 1)} "${maskSecret(m.slice(eqIdx + 1).replace(/['"\s]/g, ''))}"`;
      }
      return maskSecret(m);
    });
  }
  return out.length > 180 ? `${out.slice(0, 177)}...` : out;
}

function addHit(bucket, file, line, detail) {
  if (bucket.length < MAX_HITS_PER_CATEGORY) {
    bucket.push({ file, line, detail });
  }
}

function isTextCandidate(fileName) {
  const base = path.basename(fileName);
  if (base.startsWith('.env') || base === 'Dockerfile' || base === 'LICENSE') return true;
  const ext = path.extname(fileName).toLowerCase();
  return TEXT_EXTENSIONS.has(ext);
}

function walkFiles(rootDir) {
  const files = [];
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
        if (!IGNORED_DIRS.has(entry.name)) {
          recurse(fullPath);
        }
        continue;
      }
      if (!entry.isFile()) continue;

      if (!isTextCandidate(entry.name)) {
        skippedLargeOrBinary += 1;
        continue;
      }
      try {
        const stat = fs.statSync(fullPath);
        if (stat.size > MAX_FILE_BYTES) {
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
  return { files, skippedLargeOrBinary };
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
    });
    for (const rel of tracked.split(/\r?\n/)) {
      const trimmed = rel.trim();
      if (!trimmed) continue;
      const base = path.basename(trimmed);
      if (
        base.startsWith('.env') &&
        !/\.(example|sample|template|dist)$/i.test(base)
      ) {
        info.trackedEnvFiles.push(trimmed);
      }
    }
  } catch {
    // Non-git directory or git unavailable.
  }
  return info;
}

function detectStackFromPackageJson(pkgPath, stack) {
  try {
    const pkg = JSON.parse(fs.readFileSync(pkgPath, 'utf8'));
    const allDeps = {
      ...(pkg.dependencies || {}),
      ...(pkg.devDependencies || {}),
    };
    const depNames = Object.keys(allDeps);

    if (pkg.license) {
      stack.packageLicenses.push({
        file: pkgPath,
        license: pkg.license,
      });
    }

    const matchers = [
      ['frameworks', ['next', 'react', 'vue', 'svelte', 'astro', 'express', 'fastify', '@nestjs/core', 'hono']],
      ['auth', ['next-auth', '@auth/core', '@clerk/nextjs', '@supabase/ssr', '@supabase/auth-helpers-nextjs', 'lucia', 'better-auth', 'passport', 'jsonwebtoken', 'jose']],
      ['databasesAndBaas', ['@supabase/supabase-js', 'prisma', '@prisma/client', 'drizzle-orm', 'mongoose', 'firebase', 'firebase-admin', 'pg', 'mysql2', '@planetscale/database']],
      ['payments', ['stripe', 'mercadopago', 'asaas', '@lemonsqueezy/lemonsqueezy.js', 'pagarme']],
      ['aiSdks', ['openai', '@anthropic-ai/sdk', '@google/generative-ai', '@google/genai', 'ai', 'langchain', '@langchain/core', 'llamaindex', 'groq-sdk']],
      ['analyticsAndPixels', ['@vercel/analytics', 'posthog-js', 'mixpanel-browser', '@sentry/nextjs', 'react-ga4', 'hotjar']],
      ['securityAndRateLimit', ['@upstash/ratelimit', 'express-rate-limit', 'helmet', 'dompurify', 'isomorphic-dompurify', 'zod', 'valibot', 'joi', 'argon2', 'bcrypt', 'bcryptjs']],
      ['monitoringAndLogging', ['@sentry/nextjs', '@sentry/node', 'pino', 'winston', 'dd-trace']],
    ];

    for (const [bucket, candidates] of matchers) {
      for (const c of candidates) {
        if (depNames.includes(c) && !stack[bucket].includes(c)) {
          stack[bucket].push(c);
        }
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
      ['aiSdks', ['openai', 'anthropic', 'google-genai', 'google-generativeai', 'langchain', 'llama-index']],
      ['securityAndRateLimit', ['slowapi', 'pydantic', 'bleach']],
      ['monitoringAndLogging', ['sentry-sdk', 'structlog', 'loguru']],
    ];
    for (const [bucket, candidates] of pyMatchers) {
      for (const c of candidates) {
        if (content.includes(c) && !stack[bucket].includes(c)) {
          stack[bucket].push(c);
        }
      }
    }
  } catch {
    // Ignore read errors.
  }
}

function scan() {
  const targetDir = path.resolve(process.argv[2] || process.cwd());
  if (!fs.existsSync(targetDir)) {
    console.error(JSON.stringify({ error: `Target directory not found: ${targetDir}` }));
    process.exit(1);
  }

  const { files, skippedLargeOrBinary } = walkFiles(targetDir);
  const gitInfo = detectGitInfo(targetDir);

  const stack = {
    frameworks: [],
    auth: [],
    databasesAndBaas: [],
    payments: [],
    aiSdks: [],
    analyticsAndPixels: [],
    securityAndRateLimit: [],
    monitoringAndLogging: [],
    lockfiles: [],
    ciAndGovernanceFiles: [],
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

  const signals = {
    potentialSecrets: [],
    publicEnvSecretNames: [],
    sqlInjectionRisks: [],
    xssRisks: [],
    weakCryptoOrTlsBypass: [],
    permissiveCors: [],
    unsafeLogging: [],
    analyticsScriptsInCode: [],
    rateLimitSignals: [],
    securityHeaderSignals: [],
    hardcodedTestimonialSignals: [],
    supabaseRlsSummary: {
      tablesCreatedWithoutDetectedRlsInSameFile: [],
      serviceRoleReferences: [],
    },
    firebaseRulesSummary: {
      ruleFiles: [],
      permissiveRules: [],
    },
  };

  for (const fullPath of files) {
    const rel = path.relative(targetDir, fullPath).replace(/\\/g, '/');
    const base = path.basename(fullPath);

    if (
      base === 'package-lock.json' ||
      base === 'pnpm-lock.yaml' ||
      base === 'yarn.lock' ||
      base === 'poetry.lock' ||
      base === 'uv.lock'
    ) {
      stack.lockfiles.push(rel);
      continue;
    }

    if (base === 'package.json') {
      detectStackFromPackageJson(fullPath, stack);
    } else if (/^(requirements.*\.txt|pyproject\.toml)$/i.test(base)) {
      detectPythonDeps(fullPath, stack);
    }

    if (/^LICENSE/i.test(base)) {
      stack.licenseFiles.push(rel);
    }

    if (
      rel.startsWith('.github/workflows/') ||
      base === '.gitlab-ci.yml' ||
      base === 'dependabot.yml' ||
      base === 'renovate.json' ||
      base === 'CODEOWNERS' ||
      base === 'SECURITY.md' ||
      base === 'security.txt'
    ) {
      stack.ciAndGovernanceFiles.push(rel);
    }

    if (base.startsWith('.env')) {
      envAndGit.envFilesFound.push(rel);
      continue;
    }

    if (LEGAL_ROUTE_REGEX.test(rel) && !/\.(test|spec)\./i.test(rel)) {
      legalRoutesAndPages.push(rel);
    }

    let content;
    try {
      content = fs.readFileSync(fullPath, 'utf8');
    } catch {
      continue;
    }

    if (base === '.gitignore') {
      if (/^\s*\.env/m.test(content)) {
        envAndGit.gitignoreMentionsEnv = true;
      }
      continue;
    }

    const lines = content.split(/\r?\n/);

    // File-level Supabase SQL RLS heuristic
    if (rel.endsWith('.sql')) {
      const hasCreateTable = /\bCREATE\s+TABLE\b/i.test(content);
      const hasRls = /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(content);
      if (hasCreateTable && !hasRls) {
        signals.supabaseRlsSummary.tablesCreatedWithoutDetectedRlsInSameFile.push(rel);
      }
    }

    // File-level Firebase rules heuristic
    if (base === 'firestore.rules' || base === 'storage.rules') {
      signals.firebaseRulesSummary.ruleFiles.push(rel);
      lines.forEach((line, idx) => {
        if (/allow\s+(?:read|write|create|update|delete)[^;]*:\s*if\s+true\b/i.test(line)) {
          addHit(signals.firebaseRulesSummary.permissiveRules, rel, idx + 1, line.trim());
        }
      });
    }

    for (let i = 0; i < lines.length; i++) {
      const line = lines[i];
      const lineNo = i + 1;
      const trimmed = line.trim();
      if (!trimmed) continue;

      // Skip markdown docs for code vulnerability regexes except secret checks
      const isDoc = /\.(md|mdx|txt)$/i.test(base);

      for (const { name, regex } of SECRET_VALUE_PATTERNS) {
        regex.lastIndex = 0;
        if (regex.test(line) && !/example|placeholder|your[-_]|changeme|dummy|test/i.test(line)) {
          addHit(
            signals.potentialSecrets,
            rel,
            lineNo,
            `[${name}] ${sanitizeLineSecrets(line)}`
          );
        }
      }

      PUBLIC_SECRET_ENV_REGEX.lastIndex = 0;
      const pubMatch = line.match(PUBLIC_SECRET_ENV_REGEX);
      if (pubMatch) {
        addHit(signals.publicEnvSecretNames, rel, lineNo, pubMatch.join(', '));
      }

      if (isDoc) continue;

      // Supabase service_role references
      if (/service_role|SUPABASE_SERVICE_ROLE/i.test(line)) {
        addHit(signals.supabaseRlsSummary.serviceRoleReferences, rel, lineNo, sanitizeLineSecrets(line));
      }

      // SQL injection heuristics
      if (
        /(\$queryRawUnsafe|\$executeRawUnsafe)/.test(line) ||
        /(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^`'"]*\$\{/i.test(line) ||
        /cursor\.execute\(\s*f['"]/i.test(line)
      ) {
        addHit(signals.sqlInjectionRisks, rel, lineNo, trimmed.slice(0, 160));
      }

      // XSS heuristics
      if (/dangerouslySetInnerHTML|\.innerHTML\s*=|v-html\s*=|\{@html\b|document\.write\(/.test(line)) {
        addHit(signals.xssRisks, rel, lineNo, trimmed.slice(0, 160));
      }

      // Weak crypto or TLS bypass
      if (
        /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['"]?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False|createHash\(\s*['"](?:md5|sha1)['"]\s*\)|hashlib\.(?:md5|sha1)\(/i.test(line)
      ) {
        addHit(signals.weakCryptoOrTlsBypass, rel, lineNo, trimmed.slice(0, 160));
      }

      // Permissive CORS
      if (/Access-Control-Allow-Origin['"]?\s*[:=,]\s*['"]\*['"]|origin\s*:\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*['"]\s*\]/i.test(line)) {
        addHit(signals.permissiveCors, rel, lineNo, trimmed.slice(0, 160));
      }

      // Unsafe logging
      if (
        /(?:console\.(?:log|info|warn|error)|logger\.(?:info|debug|warn|error)|print\()/i.test(line) &&
        /\b(?:password|senha|secret|token|authorization|cookie|cpf|creditCard|req\.body)\b/i.test(line)
      ) {
        addHit(signals.unsafeLogging, rel, lineNo, trimmed.slice(0, 160));
      }

      // Analytics / tracking scripts
      if (/gtag\(|googletagmanager|fbq\(|connect\.facebook\.net|hotjar|clarity\.ms|posthog\.init|mixpanel\.init/i.test(line)) {
        addHit(signals.analyticsScriptsInCode, rel, lineNo, trimmed.slice(0, 160));
      }

      // Rate limit & security headers presence
      if (/ratelimit|rateLimit|Ratelimit|slowapi|express-rate-limit/i.test(line)) {
        addHit(signals.rateLimitSignals, rel, lineNo, trimmed.slice(0, 120));
      }
      if (/Strict-Transport-Security|Content-Security-Policy|X-Frame-Options|X-Content-Type-Options/i.test(line)) {
        addHit(signals.securityHeaderSignals, rel, lineNo, trimmed.slice(0, 120));
      }

      // Hardcoded testimonials heuristic
      if (
        /(?:testimonials|depoimentos|reviews)\s*[:=]\s*\[/i.test(line) ||
        /(?:João Silva|Maria Oliveira|Carlos Souza|Ana Costa|Sarah Johnson|John Doe)/i.test(line)
      ) {
        addHit(signals.hardcodedTestimonialSignals, rel, lineNo, trimmed.slice(0, 160));
      }
    }
  }

  const report = {
    meta: {
      targetDir,
      scannedFiles: files.length,
      skippedLargeOrBinary,
      generatedAt: new Date().toISOString(),
    },
    stack,
    envAndGit,
    legalRoutesAndPages,
    signals,
  };

  console.log(JSON.stringify(report, null, 2));
}

scan();
