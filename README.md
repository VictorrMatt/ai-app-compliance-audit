# AI App Compliance Audit (43 Requisitos — Brasil)

> **Agent Skill** compatível com [skills.sh](https://skills.sh) / [agentskills.io](https://agentskills.io) para auditar sistemas, SaaS e aplicativos feitos com IA contra **43 requisitos preventivos** de **Segurança (OWASP Top 10:2025)**, **LGPD**, **Código de Defesa do Consumidor (CDC)**, **Transparência de IA**, **Operações/Governança** e **Riscos Específicos de IA e Proteção de Menores (OWASP LLM Top 10, ECA Digital)**.

*English summary: Open-source Agent Skill (`SKILL.md` + references + zero-dependency Node.js scanner) that audits AI-built apps and SaaS codebases against 43 Brazilian legal & technical compliance requirements (OWASP Top 10:2025, OWASP LLM Top 10, LGPD, CDC / Decreto 7.962/2013, ANPD, ECA Digital / Lei 15.211/2025, AI Transparency, and DevSecOps governance).*

---

## Instalação Rápida

Instale via CLI oficial do `skills.sh` em qualquer agente compatível (Antigravity, Claude Code, Cursor, Codex, etc.):

```bash
npx skills add VictorrMatt/ai-app-compliance-audit
```

Para instalar globalmente (disponível em todos os seus projetos):

```bash
npx skills add VictorrMatt/ai-app-compliance-audit -g
```

---

## Como Usar

Depois de instalada, abra o repositório do projeto que deseja auditar e peça ao seu agente:

- **Auditoria completa (padrão, somente leitura):**
  > *"Faça uma auditoria de conformidade completa usando a skill `ai-app-compliance-audit`."*
- **Auditoria parcial de um pilar:**
  > *"Audite apenas LGPD e Privacidade com a `ai-app-compliance-audit`."*
  > *"Verifique só os itens de Segurança (01 a 10) ou CDC/IA (21 a 30)."*
  > *"Audite só os riscos de IA e menores (41 a 43)."*
- **Correção sob demanda (`fix`):**
  Após revisar o relatório gerado, peça explicitamente para corrigir os achados técnicos em ordem `P0 → P1 → P2`.

### O que a skill faz na prática
0. Levanta o contexto do produto (B2C/B2B, monetização, mobile, menores, dados sensíveis, porte) para decidir o que se aplica.
1. Executa `scripts/quick-scan.mjs` (Node.js sem dependências) para mapear stack, lockfiles, SDKs de IA/pagamento/analytics, rotas legais, `.env` exposto, RLS Supabase (entre migrations), regras Firebase, segredos (inclusive `service_role` JWT), riscos de SQLi/XSS/SSRF, chamadas e ferramentas de LLM, uploads, sinais de público menor, logs com PII e depoimentos hardcoded.
2. Roda auditoria de dependências sem instalar pacotes (`npm audit`, `pnpm audit`, `yarn audit`, `pip-audit --disable-pip`) quando aplicável.
3. Inspeciona manualmente os arquivos críticos com base nos guias em `references/`.
4. Entrega um **relatório estruturado** com:
   - Gate de lançamento (🔴/🟡/🟢), score técnico e cobertura por pilar;
   - Matriz completa dos **43 requisitos** (`PASS`, `PARTIAL`, `FAIL`, `MANUAL_CHECK`, `N/A`);
   - Achados priorizados (`P0` a `P3`) com evidência `arquivo:linha` (secrets sempre mascarados);
   - Perguntas objetivas apenas para os itens organizacionais/jurídicos aplicáveis que o código não responde;
   - Plano de remediação por fases.

---

## Estrutura da Skill

```text
skills/ai-app-compliance-audit/
├── SKILL.md                              # Instruções principais e fluxo de auditoria
├── references/
│   ├── 01-seguranca-app.md               # Itens 01–10 (OWASP / ASVS)
│   ├── 02-lgpd-privacidade.md            # Itens 11–20 (LGPD / ANPD)
│   ├── 03-cdc-consumo-ia.md              # Itens 21–30 (CDC / Decreto 7.962/2013 / IA)
│   ├── 04-operacoes-governanca.md        # Itens 31–40 (DevSecOps / ANPD 3 dias úteis)
│   ├── 05-riscos-ia-menores.md           # Itens 41–43 (OWASP LLM Top 10 / ECA Digital)
│   └── report-template.md                # Template do relatório final
└── scripts/
    └── quick-scan.mjs                    # Scanner estático somente leitura (zero deps)
tests/
└── quick-scan.test.mjs                   # Testes do scanner (node --test)
```

### Rodando os testes do scanner

```bash
node --test tests/*.test.mjs
```

As fixtures são geradas em tempo de execução num diretório temporário, para que nenhuma string com formato de segredo fique versionada.

---

## Os 43 Requisitos Auditados

### Pilar 1 — Segurança da Aplicação (01–10)
`01` Autenticação Segura · `02` Controle de Acesso · `03` Criptografia de Dados · `04` HTTPS / TLS · `05` Hashing de Senhas · `06` SQL Injection · `07` XSS / CSRF · `08` Rate Limiting · `09` Proteção de APIs · `10` Auditoria de Dependências

### Pilar 2 — LGPD e Privacidade (11–20)
`11` Política de Privacidade · `12` Bases Legais · `13` Minimização de Dados · `14` Finalidades Documentadas · `15` Gestão de Consentimento · `16` Política de Cookies · `17` Direitos dos Titulares · `18` Exclusão de Dados · `19` Retenção de Dados · `20` Contratos com Operadores

### Pilar 3 — CDC, Consumo, Licenças e IA (21–30)
`21` Termos de Uso · `22` Transparência de Preços · `23` Cobranças Transparentes · `24` Cancelamento de Assinaturas · `25` Política de Reembolso · `26` Identificação do Fornecedor · `27` Publicidade Transparente · `28` Depoimentos Autênticos · `29` Licenças de Uso · `30` Transparência sobre IA

### Pilar 4 — Operações, Segurança Contínua e Governança (31–40)
`31` Backups Automatizados · `32` Logs Seguros · `33` Monitoramento de Ameaças · `34` Resposta a Incidentes · `35` Notificação de Incidentes · `36` Testes de Segurança · `37` Revisão de Código · `38` Privilégios Administrativos · `39` Gestão de Vulnerabilidades · `40` Auditoria de Conformidade

### Pilar 5 — Riscos Específicos de IA e Proteção de Menores (41–43)
`41` Prompt Injection e Vazamento via LLM · `42` Agência e Ferramentas de IA · `43` Proteção de Crianças e Adolescentes (ECA Digital)

---

## Aviso Legal

Esta skill realiza uma **auditoria técnico-preventiva** baseada em código, interface e documentação observável no repositório. **Não constitui parecer jurídico** e **não substitui revisão por advogado especializado** em Direito Digital, LGPD, Direito do Consumidor e proteção de crianças e adolescentes.

## Licença

[MIT](./LICENSE)
