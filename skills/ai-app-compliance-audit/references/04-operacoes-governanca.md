# Pilar 4 — Operações, Segurança Contínua e Governança (Itens 31 a 40)

Guia de auditoria técnica e organizacional para os 10 requisitos de operação,
resiliência e governança contínua.
Referência principal: **LGPD Arts. 46–50**, **Resolução CD/ANPD nº 15/2024**,
**Marco Civil da Internet (Lei 12.965/2014)**, **OWASP Top 10:2025 (A08, A09,
A10) / ASVS** e **ISO/IEC 27001 (controles práticos)**.

---

## 31. Backups Automatizados
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 46º (disponibilidade e integridade)
- **O que inspecionar no código/UI:**
  - Arquivos de IaC/configuração (`terraform`, `docker-compose`, `supabase/config.toml`, scripts em `scripts/`, GitHub Actions de dump/snapshot, `vercel.json`/`render.yaml`).
  - Se o banco/storage é 100% gerenciado fora do repo, verificar se há documentação operacional (RPO/RTO, retenção de snapshots, criptografia e teste periódico de restauração).
- **Critérios:**
  - `PASS`: Backups automatizados configurados (em IaC ou confirmados no provedor gerenciado) com retenção e teste de restore definidos.
  - `PARTIAL`: Backup diário automático ativo no provedor, mas sem rotina testada de restauração nem RPO/RTO documentado.
  - `FAIL`: Banco auto-hospedado (ex.: Postgres em container/VPS) sem nenhuma rotina de backup configurada ou com volume efêmero sem persistência.
  - `MANUAL_CHECK`: Banco gerenciado fora do repositório sem configuração explícita no código.
- **Severidade padrão (se FAIL):** `P1` (`P0` se banco auto-hospedado sem backup em produção)
- **Pergunta guiada (se `MANUAL_CHECK`):** *"O banco de dados e o storage em produção possuem backups automatizados habilitados, criptografados e vocês já validaram um teste de restauração?"*

---

## 32. Logs Seguros
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP A09:2025 (Security Logging & Alerting Failures), A10:2025 (Mishandling of Exceptional Conditions) / LGPD Art. 46º / **Marco Civil Art. 15** (provedor de aplicação constituído como pessoa jurídica com fins econômicos deve guardar registros de acesso a aplicações — IP, data e hora — por **6 meses**, sob sigilo e em ambiente controlado)
- **O que inspecionar no código/UI:**
  - **Guarda de registros de acesso (Marco Civil Art. 15):** existe registro de acesso (IP + data/hora com fuso) retido por no mínimo 6 meses, com acesso restrito? Em provedores gerenciados (Vercel, Supabase, Cloudflare), a retenção padrão dos logs costuma ser bem menor que 6 meses — confirmar exportação/retenção.
  - **Vazamento em logs:** procurar `console.log`, `console.error`, `logger.*`, `print()` imprimindo `req.body`, `password`, `senha`, `token`, `authorization`, `cookie`, `cpf`, `creditCard`, `apiKey` ou prompts integrais com PII.
  - **Trilha de auditoria (Audit Trail):** eventos críticos registrados com timestamp, ator e resultado (login falho/sucesso, troca de senha, alteração de permissões, exclusão de conta/dados, ações administrativas, pagamentos).
  - **Exposição em erro:** respostas HTTP 500 não devolvem `err.stack`, queries SQL ou variáveis de ambiente ao cliente em produção.
- **Critérios:**
  - `PASS`: Logs estruturados sem PII/credenciais, respostas de erro sanitizadas em produção e trilha de auditoria para ações críticas.
  - `PARTIAL`: Sem vazamento de secrets nos logs e erros sanitizados, mas faltam logs de auditoria para eventos críticos (auth/admin/exclusão) ou a guarda de registros de acesso por 6 meses não está garantida.
  - `FAIL`: Logs imprimem senhas, tokens, headers `Authorization` ou `req.body` completo com PII, ou API retorna stack traces detalhados em produção.
- **Severidade padrão (se FAIL):** `P1` (`P0` se logar senhas/tokens/cartões em texto puro)

---

## 33. Monitoramento de Ameaças
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** OWASP A09:2025 / LGPD Art. 46º
- **O que inspecionar no código/UI:**
  - Presença de SDKs/configs de observabilidade e detecção (Sentry, Datadog, Logtail/BetterStack, OpenTelemetry, PostHog error tracking, Cloudflare WAF).
  - Atenção especial para **apps com IA:** alertas configurados para picos anômalos de consumo/custo de tokens LLM, enxurrada de erros 401/403/429 ou latência/5xx anormais.
- **Critérios:**
  - `PASS`: Monitoramento de erros e alertas ativos (incluindo segurança/cota de IA e WAF/edge quando aplicável).
  - `PARTIAL`: Há captura de exceções (ex.: Sentry), mas sem alertas de abuso/ataque ou limite/alerta de gasto de IA.
  - `FAIL`: Sistema em produção sem qualquer monitoramento de erros, logs centralizados ou alerta de abuso.
  - `MANUAL_CHECK`: Caso o monitoramento dependa exclusivamente de painel externo (Cloudflare/Vercel/AWS) não visível no repo.
- **Severidade padrão (se FAIL):** `P2` (`P1` se sem alerta/hard-limit financeiro em API de IA)
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Existe monitoramento ativo e alertas para falhas de autenticação em massa (brute-force), picos de erro 5xx e consumo anômalo/teto de gastos nas APIs de IA?"*

---

## 34. Resposta a Incidentes
- **Tipo de verificação:** `Organizacional / Jurídico` (com checagem prévia de docs no repo)
- **Base legal/técnica:** LGPD Art. 46º e Art. 50º (Boas Práticas e Governança)
- **O que inspecionar no código/UI:**
  - Buscar arquivos de documentação/runbook no repositório (`docs/incident-response*`, `RUNBOOK.md`, `SECURITY.md`, playbooks).
  - Critérios mínimos do plano: papéis/responsáveis, classificação de severidade, contenção imediata (revogar chaves/sessões, isolar serviço), preservação de evidências/logs e lições aprendidas.
- **Critérios:**
  - `PASS`: Plano/runbook documentado no repositório (ou confirmado formalmente pelo responsável) com passos de contenção e rotação de credenciais.
  - `PARTIAL`: Existem orientações parciais (ex.: apenas contato em `SECURITY.md`), mas sem runbook operacional claro.
  - `FAIL`: Após a pergunta de `MANUAL_CHECK`, o responsável declara não possuir qualquer plano ou procedimento para incidentes de vazamento/invasão.
  - `MANUAL_CHECK`: Nenhuma documentação encontrada no repositório (status inicial padrão; reclassificar após a resposta).
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"A equipe possui um Plano ou Runbook de Resposta a Incidentes documentado (quem acionar, como conter vazamentos, rotacionar chaves e preservar logs)?"*

---

## 35. Notificação de Incidentes
- **Tipo de verificação:** `Organizacional / Jurídico`
- **Base legal/técnica:** **LGPD Art. 48º** e **Resolução CD/ANPD nº 15/2024** (prazo de comunicação à ANPD e aos titulares em **3 dias úteis** a partir do conhecimento do incidente com risco ou dano relevante; **prazo em dobro** para agente de pequeno porte fora das hipóteses de alto risco — Res. CD/ANPD nº 2/2022)
- **O que inspecionar no código/UI:**
  - Buscar documentação de processo de notificação à ANPD e comunicação aos titulares no repositório (`docs/`, políticas internas).
  - Verificar se o sistema consegue identificar usuários afetados e possui canal de contato válido (e-mail verificado no banco) para comunicação tempestiva.
- **Critérios:**
  - `PASS`: Procedimento formal contempla avaliação de risco, registro de incidentes (obrigação inclusive quando não notificado, por no mínimo 5 anos) e comunicação à ANPD e titulares no prazo da Resolução CD/ANPD nº 15/2024 (**3 dias úteis**, ou em dobro se aplicável).
  - `PARTIAL`: Há intenção/processo informal, mas sem fluxo/template alinhado ao prazo de 3 dias úteis e requisitos da ANPD.
  - `FAIL`: Desconhecimento ou ausência de qualquer mecanismo/processo para notificar titulares e ANPD.
  - `MANUAL_CHECK`: Sempre confirmar se o fluxo jurídico/operacional fora do código cobre a Resolução ANPD nº 15/2024.
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Vocês têm procedimento definido para avaliar incidentes de dados e notificar a ANPD e os usuários afetados em até 3 dias úteis (Resolução ANPD nº 15/2024), mantendo registro interno mesmo dos casos não notificáveis?"*

---

## 36. Testes de Segurança
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** OWASP ASVS V1 / DevSecOps
- **O que inspecionar no código/UI:**
  - Existência de suíte de testes (`__tests__`, `*.test.*`, `*.spec.*`, `pytest`, Playwright) cobrindo casos negativos de autenticação, autorização (401/403/IDOR), validação de entrada e webhooks.
  - Workflows de CI (`.github/workflows/*`, `.gitlab-ci.yml`) rodando testes, SAST (`semgrep`, `codeql`) ou scanner de secrets (`gitleaks`, `trufflehog`).
- **Critérios:**
  - `PASS`: Existem testes automatizados cobrindo fluxos críticos de segurança/auth e/ou SAST/secret-scan ativo no CI.
  - `PARTIAL`: Há testes funcionais ou de build no CI, mas sem testes de autorização/segurança nem SAST/secret scanning.
  - `FAIL`: Zero testes automatizados e nenhuma verificação de segurança em CI/pré-deploy.
- **Severidade padrão (se FAIL):** `P2`

---

## 37. Revisão de Código
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** OWASP A08:2025 (Software or Data Integrity Failures) / Governança de código gerado por IA
- **O que inspecionar no código/UI:**
  - Presença de `CODEOWNERS`, templates de PR (`.github/PULL_REQUEST_TEMPLATE.md`), scripts de lint/typecheck (`eslint`, `tsc --noEmit`, `ruff`, `mypy`) e pipelines de CI bloqueantes antes do merge.
  - Confirmação de revisão humana obrigatória (especialmente importante quando o código é gerado/alterado por IA) em módulos de auth, pagamentos, banco/RLS e tratamento de PII.
- **Critérios:**
  - `PASS`: CI com lint/typecheck/testes configurado + proteção de branch / revisão humana por PR confirmada.
  - `PARTIAL`: Lint/typecheck existem localmente ou no CI, mas commits vão direto na `main` sem revisão obrigatória.
  - `FAIL`: Sem lint/typecheck/CI e código gerado por IA publicado diretamente em produção sem revisão humana.
  - `MANUAL_CHECK`: Confirmar configurações de branch protection no GitHub/GitLab (não visíveis apenas pelos arquivos locais).
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"A branch principal do repositório possui proteção exigindo revisão humana via Pull Request e checks automáticos (lint/typecheck/testes) antes de ir para produção?"*

---

## 38. Privilégios Administrativos
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** Princípio do Menor Privilégio (OWASP A01:2025 / LGPD Art. 46º)
- **O que inspecionar no código/UI:**
  - Rotas/painéis `/admin` e scripts de gestão: exigem verificação explícita de papel `admin` no servidor (e idealmente MFA/sessão separada), nunca apenas ocultar item de menu no frontend.
  - Uso da `service_role` / credenciais root restrito apenas a funções específicas no backend (nunca exposta ao cliente ou usada como padrão onde RLS deveria atuar).
  - Registro de log de auditoria quando um administrador acessa dados de outro usuário, altera planos ou executa ações destrutivas.
- **Critérios:**
  - `PASS`: Privilégios mínimos aplicados, rotas admin protegidas no servidor com checagem rigorosa de role, sem abuso de `service_role` e com trilha de auditoria.
  - `PARTIAL`: Proteção admin existe no servidor, mas falta trilha de auditoria de ações administrativas ou escopo excessivo de credenciais de banco.
  - `FAIL`: Painel/API `/admin` sem checagem server-side de role (só autenticação comum ou oculto na UI), e-mail admin hardcoded sem controle adequado, ou credencial root compartilhada.
  - `MANUAL_CHECK`: Sistema sem área administrativa no código — a administração acontece direto no banco/painel cloud; confirmar menor privilégio, MFA e contas individuais nesses painéis. (Não use `N/A`: sempre existe alguém com acesso administrativo.)
- **Severidade padrão (se FAIL):** `P0` (rota admin exposta) ou `P1`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Quem tem acesso administrativo ao banco, ao painel cloud e ao gateway de pagamento? As contas são individuais, com MFA, e a chave `service_role`/root fica restrita ao backend?"*

---

## 39. Gestão de Vulnerabilidades
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** OWASP A03:2025 (Software Supply Chain Failures) / LGPD Art. 46º
- **O que inspecionar no código/UI:**
  - Presença de `.github/dependabot.yml`, `renovate.json`, ou workflow agendado de scan de dependências/containers.
  - Presença de `SECURITY.md` (ou `/.well-known/security.txt`) informando canal seguro para reporte de vulnerabilidades.
  - Processo definido de triagem e prazo (SLA) para correção de vulnerabilidades críticas/altas após descoberta.
- **Critérios:**
  - `PASS`: Automação de atualização/scan configurada (Dependabot/Renovate/CI), canal de reporte (`SECURITY.md`/`security.txt`) e processo contínuo de correção.
  - `PARTIAL`: Dependabot ou scan existe, mas sem canal de divulgação nem SLA definido de correção.
  - `FAIL`: Nenhuma automação, nenhum canal de reporte nem processo de atualização contínua de segurança.
  - `MANUAL_CHECK`: Caso use ferramenta externa de gestão de vulnerabilidades fora do repo.
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Existe uma rotina definida (ex.: alertas de segurança do GitHub/Dependabot com prazo de correção) para tratar vulnerabilidades descobertas após o lançamento?"*

---

## 40. Auditoria de Conformidade
- **Tipo de verificação:** `Organizacional / Jurídico`
- **Base legal/técnica:** LGPD Art. 50º (Governança) e Art. 6º, X (Responsabilização e Prestação de Contas / *Accountability*)
- **O que inspecionar no código/UI:**
  - Buscar histórico de auditorias anteriores, checklists de release, documentação de governança (`docs/compliance*`, relatórios anteriores).
  - **A execução desta auditoria não conta como evidência de processo recorrente.** O item avalia se já existe cadência definida (ex.: trimestral ou a cada release relevante) com histórico de relatórios e responsáveis.
- **Critérios:**
  - `PASS`: Processo recorrente documentado de revisão de conformidade (LGPD + CDC + Segurança) com registro de evidências e responsáveis.
  - `PARTIAL`: Auditorias pontuais são feitas antes de lançamentos, mas sem periodicidade fixa nem histórico estruturado.
  - `FAIL`: Nenhuma revisão periódica ou registro de conformidade após alterações no sistema.
  - `MANUAL_CHECK`: Verificar se existe calendário/processo formal de revisão contínua fora do código.
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Vocês possuem uma cadência definida (ex.: trimestral ou a cada grande release com IA/novos dados) para reauditar segurança, LGPD, CDC e manter evidências de conformidade?"*
