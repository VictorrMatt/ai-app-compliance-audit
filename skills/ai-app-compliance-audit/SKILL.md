---
name: ai-app-compliance-audit
description: >-
  Audita sistemas, SaaS e apps feitos com IA contra 40 requisitos de Segurança
  (OWASP/ASVS), LGPD (Lei 13.709/2018 e ANPD), Código de Defesa do Consumidor
  (CDC / Decreto 7.962/2013), Transparência de IA e Operações/Governança. Use
  quando o usuário pedir auditoria de conformidade, revisão de segurança,
  LGPD ou CDC, checklist para evitar processos jurídicos em apps feitos com IA,
  ou auditoria parcial de um desses pilares.
license: MIT
metadata:
  author: VictorrMatt
  version: "1.0.0"
---

# AI App Compliance Audit (40 Requisitos — Brasil)

Skill de auditoria preventiva técnica e documental para sistemas e aplicativos
(especialmente construídos com assistência de IA), cobrindo **40 requisitos**
divididos em **4 pilares** com foco regulatório brasileiro (**LGPD**, **CDC**,
**Decreto do E-commerce 7.962/2013**, **Resolução CD/ANPD nº 15/2024**,
**OWASP Top 10 / ASVS** e **Transparência sobre IA**).

> [!IMPORTANT]
> **Aviso Legal Obrigatório:** Esta auditoria tem caráter **técnico-preventivo**
> e identifica riscos no código, na interface e em lacunas documentais
> observáveis. **Ela não constitui parecer jurídico e não substitui revisão
> por advogado especializado** em Direito Digital, LGPD e Direito do Consumidor.

---

## Modos de Execução

1. **`full` (padrão — somente leitura):** Audita todos os **40 requisitos**
   (itens `01` a `40`), inspecionando código/configuração primeiro e listando ao
   final apenas as perguntas de validação organizacional/jurídica aplicáveis ao
   projeto. **Não modifica arquivos do repositório.**
2. **`partial` (somente leitura):** Quando o usuário pedir apenas um recorte
   (ex.: *"audite só Segurança"*, *"verifique apenas LGPD"*, *"cheque CDC e IA"*),
   carregue e execute **somente** o(s) arquivo(s) de referência do(s) pilar(es)
   solicitado(s).
3. **`fix` (sob demanda explícita):** Só entre neste modo se o usuário pedir
   explicitamente para corrigir achados após a auditoria. Corrija em ordem de
   prioridade **`P0 → P1 → P2`**, validando cada correção com testes/build/scan
   e sem inventar textos jurídicos finais sem alertar sobre revisão legal.

---

## Mapa dos 4 Pilares (40 Requisitos)

Carregue sob demanda (Progressive Disclosure) apenas os pilares incluídos no
escopo da auditoria:

- **Pilar 1 — Segurança da Aplicação (Itens 01–10):**
  [01-seguranca-app.md](./references/01-seguranca-app.md)
  *(Autenticação Segura, Controle de Acesso, Criptografia de Dados, HTTPS/TLS,
  Hashing de Senhas, SQL Injection, XSS/CSRF, Rate Limiting, Proteção de APIs,
  Auditoria de Dependências)*
- **Pilar 2 — LGPD e Privacidade (Itens 11–20):**
  [02-lgpd-privacidade.md](./references/02-lgpd-privacidade.md)
  *(Política de Privacidade, Bases Legais, Minimização de Dados, Finalidades
  Documentadas, Gestão de Consentimento, Política de Cookies, Direitos dos
  Titulares, Exclusão de Dados, Retenção de Dados, Contratos com Operadores)*
- **Pilar 3 — CDC, Consumo, Licenças e IA (Itens 21–30):**
  [03-cdc-consumo-ia.md](./references/03-cdc-consumo-ia.md)
  *(Termos de Uso, Transparência de Preços, Cobranças Transparentes,
  Cancelamento de Assinaturas, Política de Reembolso, Identificação do
  Fornecedor, Publicidade Transparente, Depoimentos Autênticos, Licenças de Uso,
  Transparência sobre IA)*
- **Pilar 4 — Operações, Segurança Contínua e Governança (Itens 31–40):**
  [04-operacoes-governanca.md](./references/04-operacoes-governanca.md)
  *(Backups Automatizados, Logs Seguros, Monitoramento de Ameaças, Resposta a
  Incidentes, Notificação de Incidentes, Testes de Segurança, Revisão de Código,
  Privilégios Administrativos, Gestão de Vulnerabilidades, Auditoria de
  Conformidade)*
- **Template do Relatório Final:**
  [report-template.md](./references/report-template.md)

---

## Procedimento de Auditoria (Passo a Passo)

### Passo 1 — Varredura Automática Inicial (Somente Leitura)
Execute o script auxiliar sem dependências para mapear a stack, rotas legais,
`.env`, padrões de risco e sinais determinísticos no projeto alvo:

```bash
node "<caminho-desta-skill>/scripts/quick-scan.mjs" "<caminho-do-projeto>"
```

Se `node` não estiver disponível no ambiente, execute buscas equivalentes com
as ferramentas de busca/leitura disponíveis e registre a limitação.

### Passo 2 — Auditoria de Dependências (Somente Leitura)
Se o `quick-scan.mjs` detectar lockfiles e o Pilar 1 (item 10) ou Pilar 4
(item 39) estiver no escopo, execute **apenas comandos read-only** compatíveis
com o gerenciador detectado (sem instalar pacotes nem alterar lockfiles):

- Node (`package-lock.json`): `npm audit --json`
- pnpm (`pnpm-lock.yaml`): `pnpm audit --json`
- Yarn (`yarn.lock`): `yarn audit --json` (ou `yarn npm audit --json` em Berry)
- Python (`requirements*.txt` / `poetry.lock` / `uv.lock`): `pip-audit` (se instalado)

Se o ambiente estiver offline ou o comando falhar, **não simule resultados**:
registre o motivo exato e marque como `MANUAL_CHECK` ou `PARTIAL`.

### Passo 3 — Inspeção Manual Guiada pelos Pilares
1. Leia os arquivos em `references/` correspondentes ao escopo (`full` ou `partial`).
2. Inspecione os arquivos críticos apontados pelo `quick-scan.mjs` (auth,
   middleware, rotas de API, schema/migrations/RLS, regras Firebase,
   `next.config.*` / config do servidor, checkout/webhooks, páginas legais,
   chamadas/prompts de IA, componentes de landing page, logging e CI/CD).
3. Para projetos grandes, você pode delegar buscas paralelas por pilar a
   subagentes de leitura (`research`), mantendo a consolidação e evidências
   verificadas antes de emitir o relatório.

### Passo 4 — Classificação dos 40 Requisitos
Atribua a cada item aplicável no escopo exatamente **1 status**:

- **`PASS`**: Evidência objetiva verificada no código/configuração/documento
  (`arquivo:linha`) cobrindo os critérios mínimos do item.
- **`PARTIAL`**: Controle existe, mas está incompleto, inconsistente entre
  rotas/camadas, ou sem validação em um ponto crítico.
- **`FAIL`**: Ausência de controle obrigatório ou vulnerabilidade/violação direta
  confirmada com evidência (`arquivo:linha`).
- **`MANUAL_CHECK`**: Item organizacional, contratual ou de infraestrutura
  externa não verificável apenas pelo repositório (ex.: DPA assinado, backup
  gerenciado em nuvem, SLA real de atendimento). **Só faça pergunta ao usuário
  quando o item for aplicável ao projeto.**
- **`N/A`**: Recurso inexistente no escopo do sistema (sempre justificar: ex.,
  itens `22`–`25` em ferramenta interna gratuita sem cobrança; item `05` quando
  usa exclusivamente OAuth/Magic Link; item `30` quando não usa IA).

Atribua severidade para todo `FAIL` e `PARTIAL`:
- **`P0` (Crítico):** Exposição imediata de dados/secrets, bypass de auth/RLS,
  SQLi/XSS explorável, cobrança abusiva sem cancelamento ou risco jurídico grave.
- **`P1` (Alto):** Falha relevante de segurança/LGPD/CDC com impacto direto em
  titulares, consumidores ou disponibilidade/custo (ex.: IA sem rate limit).
- **`P2` (Médio):** Lacuna de endurecimento, clareza documental ou processo.
- **`P3` (Baixo):** Melhoria recomendada / boa prática complementar.

### Passo 5 — Cálculo do Scorecard
Para cada pilar no escopo e para o total geral:

```text
Score Técnico (%) = ((PASS + 0.5 * PARTIAL) / (PASS + PARTIAL + FAIL)) * 100
```

- Exclua `N/A` e `MANUAL_CHECK` do denominador técnico para não distorcer o
  score do código.
- Exiba as contagens de `MANUAL_CHECK` separadamente como *"Pendências
  organizacionais/jurídicas"*.
- Se `(PASS + PARTIAL + FAIL) == 0` em um pilar, exiba `N/A (0 itens técnicos)`.

### Passo 6 — Entrega do Relatório
1. Gere o relatório completo seguindo [report-template.md](./references/report-template.md)
   como **artefato da conversa** (no diretório de artefatos). **Não crie nem
   altere arquivos dentro do repositório auditado**, salvo pedido explícito do
   usuário.
2. No chat, entregue um **resumo executivo curto** contendo:
   - Link para o artefato completo;
   - Scorecard por pilar e Score Técnico geral;
   - Quantidade de achados `P0` / `P1` / `P2` / `P3` e os top bloqueadores;
   - Bloco enxuto **somente** com as perguntas de `MANUAL_CHECK` aplicáveis;
   - Próximo passo opcional: responder os pontos manuais para fechar o relatório
     ou autorizar o modo `fix` nos itens técnicos.

---

## Regras Inegociáveis de Qualidade

1. **Evidência obrigatória:** Nunca marque `PASS`, `PARTIAL` ou `FAIL` sem
   citar caminho de arquivo, símbolo ou saída de comando realmente observada.
2. **Sigilo de credenciais:** Nunca imprima valores reais de tokens, chaves de
   API, senhas ou PII no relatório; mascare sempre (ex.: `sk-****...8f2a`).
3. **Sem falsos negativos por omissão:** Se um arquivo-chave não pôde ser lido
   ou não existe no repo (ex.: regras de firewall no provedor cloud), classifique
   como `MANUAL_CHECK` explicando exatamente o que verificar fora do código.
4. **Sem edição surpresa:** Durante `audit`, não altere código, dependências ou
   documentos do projeto analisado.
