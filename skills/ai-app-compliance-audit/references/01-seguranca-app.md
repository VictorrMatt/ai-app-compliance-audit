# Pilar 1 — Segurança da Aplicação (Itens 01 a 10)

Guia de auditoria técnica para os 10 requisitos de segurança de aplicação.
Referência principal: **OWASP Top 10:2025**, **OWASP API Security Top 10**,
**OWASP ASVS** e dever de segurança técnica da **LGPD (Art. 46)**.

> Numeração OWASP 2025 usada aqui: A01 Broken Access Control (inclui SSRF) ·
> A02 Security Misconfiguration · A03 Software Supply Chain Failures ·
> A04 Cryptographic Failures · A05 Injection · A06 Insecure Design ·
> A07 Authentication Failures · A08 Software or Data Integrity Failures ·
> A09 Security Logging & Alerting Failures · A10 Mishandling of Exceptional Conditions.

---

## 01. Autenticação Segura
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A07:2025 (Authentication Failures) / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - Fluxo de login/sessão/JWT: cookies de sessão com flags `HttpOnly`, `Secure` (em prod) e `SameSite=Lax` ou `Strict`.
  - Verificação de JWT no servidor (`jwt.verify` / SDK oficial com algoritmo explícito e expiração `exp`); nunca usar apenas `jwt.decode()`.
  - Em Next.js + Supabase: preferir `supabase.auth.getUser()` no servidor/middleware (evitar confiar em `getSession()` no server para decisões de autorização).
  - Proteção contra enumeração de contas (mensagens genéricas no login/recuperação de senha), tokens de reset de senha com expiração curta e uso único.
  - Disponibilidade de MFA para perfis sensíveis/admin quando aplicável.
- **Armadilhas comuns em apps feitos com IA:**
  - Proteção apenas em componente React (`useEffect` redirecionando no client) deixando Server Actions, `/api/*` ou rotas de backend abertas.
  - Guardar JWT ou token de sessão em `localStorage` sem necessidade quando há cookies `HttpOnly` disponíveis.
- **Critérios:**
  - `PASS`: Autenticação validada no servidor em todas as rotas protegidas, cookies/JWT configurados com segurança e sem bypass client-side.
  - `PARTIAL`: Auth server-side presente na maioria das rotas, mas faltam flags de cookie, expiração curta ou proteção em uma rota secundária.
  - `FAIL`: Rotas/Server Actions sensíveis sem verificação de sessão no servidor, `jwt.decode` sem assinatura ou bypass trivial.
  - `N/A`: Sistema puramente estático/público sem contas de usuário ou área autenticada.
- **Severidade padrão (se FAIL):** `P0`

---

## 02. Controle de Acesso
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A01:2025 (Broken Access Control) / API1 (BOLA/IDOR) / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - Toda leitura/escrita/exclusão por ID (`req.params.id`, `searchParams`, body) verifica `userId === record.ownerId` ou permissão RBAC/tenant no servidor (**anti-IDOR**).
  - **Supabase:** Verificar migrations/SQL se `ALTER TABLE ... ENABLE ROW LEVEL SECURITY` está ativo em todas as tabelas de usuário/negócio e se as `POLICY` restringem `auth.uid()`.
  - **Firebase:** Inspecionar `firestore.rules` e `storage.rules` contra regras abertas (`allow read, write: if true;` ou sem checar `request.auth.uid`).
  - **Next.js Middleware/Proxy:** Não confiar exclusivamente em `middleware.ts` (renomeado para `proxy.ts` a partir do Next.js 16) se houver Server Actions ou API Routes acessíveis diretamente; validar autorização dentro de cada handler. Autorização só na borda já foi contornada na prática (ex.: CVE-2025-29927, bypass de middleware via cabeçalho `x-middleware-subrequest` em versões vulneráveis do Next.js).
- **Critérios:**
  - `PASS`: Autorização server-side (ownership/RBAC/tenant) e/ou RLS/Security Rules verificadas em todas as entidades.
  - `PARTIAL`: Auth presente, mas falta checagem de ownership/role em parte dos endpoints ou tabelas auxiliares sem RLS.
  - `FAIL`: IDOR direto, RLS desabilitado em tabelas com PII/dados de tenant, regras Firebase `if true`, ou ação admin acessível por usuário comum.
  - `N/A`: Sistema sem autenticação e sem dados privados/multi-usuário.
- **Severidade padrão (se FAIL):** `P0`

---

## 03. Criptografia de Dados
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A04:2025 (Cryptographic Failures) / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - Dados altamente sensíveis armazenados em repouso (chaves de API de terceiros inseridas pelo usuário, tokens OAuth `access_token`/`refresh_token`, dados bancários/documentos críticos): verificar criptografia em nível de aplicação (`AES-256-GCM`, KMS, Vault) quando não devem ficar legíveis.
  - Ausência de chaves criptográficas hardcoded no código-fonte (`const SECRET = "..."`) ou IVs fixos/reutilizados.
  - Criptografia gerenciada em nuvem (RDS/Supabase/Cloud Storage) quando aplicável via IaC ou confirmação operacional.
- **Critérios:**
  - `PASS`: Tokens/secrets de usuários e chaves sensíveis protegidos (criptografia forte ou cofre/KMS), sem chaves hardcoded; criptografia gerenciada confirmada se aplicável.
  - `PARTIAL`: Há criptografia em repouso gerenciada pelo provedor, mas tokens OAuth/chaves de integração de usuários ficam em texto puro no banco, ou falta confirmar criptografia do bucket/banco gerenciado.
  - `FAIL`: Chaves de criptografia hardcoded no código, algoritmos quebrados (DES, RC4, ECB) ou armazenamento inseguro de credenciais em texto puro.
  - `MANUAL_CHECK`: Caso o código delegue 100% para banco/storage gerenciado sem IaC no repositório, confirmar criptografia em repouso no provedor.
- **Severidade padrão (se FAIL):** `P1` (`P0` se expuser credenciais/chaves privadas)
- **Pergunta guiada (se `MANUAL_CHECK`):** *"O banco de dados e o armazenamento de arquivos em produção estão com criptografia em repouso (encryption at rest) habilitada no provedor cloud?"*

---

## 04. HTTPS / TLS
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A04:2025 / A02:2025 / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - Ausência de desabilitação de TLS: `NODE_TLS_REJECT_UNAUTHORIZED=0`, `rejectUnauthorized: false`, `verify=False` (Python `requests`), `curl -k`.
  - Chamadas externas, webhooks e callbacks usando `https://` (não `http://` em produção).
  - Cabeçalho `Strict-Transport-Security` (HSTS) configurado em `next.config.*`, `vercel.json`, Nginx, Cloudflare ou middleware.
  - Redirecionamento automático HTTP -> HTTPS na borda/servidor.
- **Critérios:**
  - `PASS`: Sem bypass de certificado, endpoints externos em `https://`, e HSTS/redirect configurados (ou delegados claramente à plataforma documentada).
  - `PARTIAL`: Sem bypass de TLS, mas sem cabeçalho HSTS explícito no app/configuração.
  - `FAIL`: Código desativa validação TLS em produção (`rejectUnauthorized: false`, `verify=False`) ou trafega credenciais/PII em `http://`.
- **Severidade padrão (se FAIL):** `P0` (bypass TLS / HTTP em auth). Ausência apenas de HSTS é `PARTIAL` com severidade `P2`.

---

## 05. Hashing de Senhas
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A07:2025 / ASVS V2.4 / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - Se o sistema armazena/valida senhas próprias: uso de `argon2` (`argon2id`), `bcrypt` (cost >= 10, ideal >= 12), `scrypt` ou `PBKDF2` com salt único por usuário.
  - Se delega autenticação para Supabase Auth, Clerk, Auth0, Firebase Auth, Cognito ou OAuth puro: confirmar que o app não salva cópia própria da senha em tabela paralela.
  - **Proibido:** senha em texto puro, `md5`, `sha1`, `sha256` puro sem KDF/salt, ou comparação não constante em tokens sensíveis.
- **Critérios:**
  - `PASS`: Usa KDF forte (`argon2id`/`bcrypt`/`scrypt`) com salt ou delega integralmente a IdP confiável sem armazenar senha local.
  - `PARTIAL`: Usa `bcrypt` com cost baixo (< 10) ou `PBKDF2` com poucas iterações.
  - `FAIL`: Senha em texto puro, criptografia reversível de senha, ou hash fraco (`MD5`, `SHA1`, `SHA256` direto).
  - `N/A`: Sistema usa exclusivamente OAuth/SSO/Magic Link sem fluxo de senha.
- **Severidade padrão (se FAIL):** `P0`

---

## 06. SQL Injection
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A05:2025 (Injection)
- **O que inspecionar no código/UI:**
  - Queries parametrizadas / ORM seguro (Prisma query methods, Drizzle, TypeORM QueryBuilder com parâmetros, SQLAlchemy bound params, Supabase PostgREST client).
  - Pontos críticos: `$queryRawUnsafe`, `executeRawUnsafe`, interpolação em template strings dentro de SQL (`` `SELECT ... ${var}` ``), `cursor.execute(f"SELECT ... {var}")`, `.or(...)` / `.filter(...)` do Supabase com input concatenado sem sanitização, ou operadores MongoDB (`$where`, objeto `req.body` direto em `find()`).
  - **Atenção a falsos positivos do scanner:** `prisma.$queryRaw`/`sql` com template *tagged* (`` $queryRaw`... ${id}` ``) é parametrizado e seguro; `$queryRawUnsafe` e templates **não** tagged não são.
- **Critérios:**
  - `PASS`: Todas as consultas observadas usam parametrização ou APIs seguras de ORM sem concatenação de entrada do usuário.
  - `PARTIAL`: ORM usado no geral, mas há query dinâmica (ex.: `ORDER BY` / coluna dinâmica) sem whitelist estrita.
  - `FAIL`: Concatenação ou template literal de entrada não confiável em query SQL/NoSQL.
  - `N/A`: Aplicação não possui banco de dados nem engine de query.
- **Severidade padrão (se FAIL):** `P0`

---

## 07. XSS / CSRF
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A05:2025 (Injection — XSS) & A01:2025 (CSRF)
- **O que inspecionar no código/UI:**
  - **XSS:** Uso de `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `document.write`, `v-html`, `{@html}`, `eval()`, `new Function()` — especialmente perigoso ao renderizar **respostas Markdown/HTML vindas de LLMs** sem `DOMPurify`/`sanitize-html`.
  - Presença de `Content-Security-Policy` (CSP) ou mitigação configurada.
  - **CSRF:** Quando há autenticação por cookies, verificar `SameSite=Lax|Strict`, token CSRF explícito ou checagem de cabeçalho `Origin`/`Referer` em rotas mutáveis (`POST`, `PUT`, `PATCH`, `DELETE`), evitando mutações de estado via `GET`.
- **Critérios:**
  - `PASS`: Outputs dinâmicos e de IA escapados/sanitizados com biblioteca confiável + proteção CSRF adequada ao modelo de sessão.
  - `PARTIAL`: React/framework escapa por padrão e há `SameSite=Lax`, mas falta sanitização em renderizador Markdown de IA ou falta CSP.
  - `FAIL`: `dangerouslySetInnerHTML` / `innerHTML` com conteúdo de usuário ou LLM sem sanitização, ou mutação autenticada por cookie `SameSite=None` sem CSRF token.
- **Severidade padrão (se FAIL):** `P0` (XSS armazenado/refletido ou CSRF crítico). Ausência apenas de CSP é `PARTIAL` com severidade `P2`.

---

## 08. Rate Limiting
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP API4 (Unrestricted Resource Consumption), LLM10 (Unbounded Consumption) & A07:2025 (Brute Force)
- **O que inspecionar no código/UI:**
  - Limitação de taxa por IP/usuário em:
    1. Autenticação (`/login`, `/signup`, `/forgot-password`, OTP/magic link).
    2. **Endpoints de IA/LLM** (geração de texto, imagem, áudio, RAG/embeddings) — falha clássica em apps com IA que gera prejuízo financeiro/DoS em minutos.
    3. Formulários públicos (contato, waitlist) e endpoints de exportação/webhooks.
  - Bibliotecas/serviços comuns: `@upstash/ratelimit`, `express-rate-limit`, `rate-limiter-flexible`, `slowapi` (FastAPI), Cloudflare/WAF rules.
  - Em apps com IA: verificar também limites de tamanho de prompt (`max_tokens`, `maxLength`), timeout e cota por usuário/plano.
- **Critérios:**
  - `PASS`: Rate limiting implementado no servidor/gateway cobrindo auth e endpoints custosos (incluindo rotas de IA).
  - `PARTIAL`: Rate limit existe apenas no login (ou apenas no proxy) e falta nas rotas de IA/custosas, ou vice-versa.
  - `FAIL`: Nenhum rate limiting ou controle de cota em endpoints públicos, auth ou chamadas pagas de IA.
- **Severidade padrão (se FAIL):** `P1` (`P0` se endpoint público anônimo aciona API paga de IA sem limite)

---

## 09. Proteção de APIs
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP API Security Top 10 (API3, API7, API8, API9), A01:2025 (SSRF), A02:2025 / LGPD Art. 46
- **O que inspecionar no código/UI:**
  - **Secrets no Frontend:** Nenhuma chave privada (`OPENAI_API_KEY`, `SUPABASE_SERVICE_ROLE_KEY`, `sb_secret_*`, `STRIPE_SECRET_KEY`, `FIREBASE_PRIVATE_KEY`) em variáveis expostas ao cliente (`NEXT_PUBLIC_*`, `EXPO_PUBLIC_*`, `VITE_*`, `REACT_APP_*`, `VUE_APP_*`) ou código client-side. **Em apps mobile, todo segredo embutido no bundle é extraível.** Chaves públicas por design (Firebase Web API Key, Supabase anon/publishable, Maps) não são vazamento, mas devem estar restritas por domínio/app e protegidas por RLS/Security Rules.
  - **Validação de entrada:** Schemas explícitos no servidor (`zod`, `valibot`, `joi`, `pydantic`) rejeitando campos inesperados (prevenção de Mass Assignment / BOPLA).
  - **CORS:** Sem `Access-Control-Allow-Origin: *` combinado com `credentials: true` ou origens arbitrárias refletidas.
  - **Webhooks de pagamento/serviços:** Validação criptográfica da assinatura (`stripe.webhooks.constructEvent`, HMAC Mercado Pago/Asaas, Svix/Clerk) antes de processar eventos.
  - **SSRF:** Recursos que buscam URL fornecida pelo usuário ("resuma este link", importação por URL, webhooks configuráveis, ferramentas de IA de navegação) devem validar esquema (`https`), resolver DNS e bloquear IPs privados/loopback/link-local (`127.0.0.0/8`, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.169.254` — metadados de cloud), limitar redirecionamentos, tamanho e timeout.
  - **Upload de arquivos:** validação de tipo (por conteúdo/magic bytes, não só extensão), limite de tamanho, nome gerado pelo servidor, buckets **privados** com URLs assinadas e expiração curta (ex.: Supabase Storage `public: false`, políticas de Storage com `auth.uid()`), e cuidado com SVG/HTML servidos no mesmo domínio (XSS).
  - **Headers & Payload:** `X-Content-Type-Options: nosniff`, `X-Frame-Options` ou `frame-ancestors`, remoção de stack traces em respostas de erro de produção.
- **Critérios:**
  - `PASS`: Secrets apenas no servidor, validação de schema nas entradas, CORS restrito, assinatura verificada em webhooks e respostas de erro seguras.
  - `PARTIAL`: Secrets protegidos e webhooks assinados, mas faltam security headers, validação de schema em rotas secundárias ou limites de upload.
  - `FAIL`: Secret privilegiado exposto no frontend/repo, **qualquer** webhook sem verificação de assinatura confiável, SSRF explorável, bucket público com dados de usuários, ou CORS `*` com credenciais.
- **Severidade padrão (se FAIL):** `P0` (secret exposto / webhook sem assinatura / SSRF para rede interna / bucket público com PII) ou `P1` (falta de validação/CORS aberto)

---

## 10. Auditoria de Dependências
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A03:2025 (Software Supply Chain Failures)
- **O que inspecionar no código/UI:**
  - Existência de lockfile (`stack.lockfiles` do scanner: `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `bun.lock`, `poetry.lock`, `uv.lock`, `Pipfile.lock`, ou `requirements.txt` com versões fixadas).
  - Resultado do comando de auditoria do Passo 2 do SKILL.md (sem instalar pacotes) buscando CVEs `critical` e `high`.
  - **Supply chain em apps com IA:** pacotes sugeridos por IA que não existem ou têm nome parecido com pacotes populares (*slopsquatting*/*typosquatting*), dependências instaladas por URL/Git sem versão fixada, e scripts `postinstall` desconhecidos.
  - Uso de versões com suporte ativo (ex.: Node/Next/React/FastAPI sem vulnerabilidades conhecidas de RCE/SSRF/auth bypass).
- **Critérios:**
  - `PASS`: Lockfile presente e zero vulnerabilidades `critical` ou `high` reportadas (ou apenas em devDependencies sem exposição documentada).
  - `PARTIAL`: Lockfile presente, há vulnerabilidades `high` sem fix imediato ou somente `moderate`/`low`, ou auditoria offline não pôde consultar registro.
  - `FAIL`: Sem lockfile ou vulnerabilidades `critical`/`high` exploráveis em dependências de produção.
  - `MANUAL_CHECK`: Ambiente sem acesso ao registro de pacotes para validar CVEs atualizadas (registrar comando recomendado para o usuário rodar).
- **Severidade padrão (se FAIL):** `P1` (`P0` para RCE/Auth Bypass crítico em produção)
