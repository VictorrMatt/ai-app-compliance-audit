# Relatório de Auditoria Preventiva — Conformidade de App (43 Requisitos)

- **Projeto / Repositório:** `<nome ou caminho>`
- **Data da Auditoria:** `<YYYY-MM-DD>`
- **Escopo:** `<Completa (43 itens) | Parcial: Pilar(es) X>`
- **Stack Detectada:** `<frameworks, auth, banco/BaaS, pagamentos, provedores de IA, analytics>`
- **Comandos Executados:** `<quick-scan.mjs (versão), npm/pnpm/yarn/pip-audit (ou motivo se indisponível)>`
- **Categorias truncadas no scanner:** `<meta.truncatedCategories ou "nenhuma">`

> [!IMPORTANT]
> **Aviso Legal:** Este relatório reflete uma auditoria **técnico-preventiva**
> baseada nos arquivos e configurações inspecionados no repositório. **Não
> constitui parecer jurídico e não substitui revisão por advogado especializado**
> em LGPD, Direito do Consumidor (CDC), proteção de crianças e adolescentes e
> Direito Digital.

---

## 0. Contexto e Premissas (Passo 0)

| Fator | Valor | Fonte / Premissa |
| :--- | :--- | :--- |
| Público (B2C / B2B) | `<...>` | `<evidência ou "premissa: ...">` |
| Monetização | `<...>` | `<...>` |
| Plataforma (web / iOS / Android) | `<...>` | `<...>` |
| Menores de idade (direcionado / acesso provável / não) | `<...>` | `<...>` |
| Dados sensíveis / domínio de alto risco | `<...>` | `<...>` |
| Agente de pequeno porte (Res. CD/ANPD nº 2/2022) e alto risco | `<...>` | `<...>` |
| Usuários fora do Brasil (fora do escopo) | `<...>` | `<...>` |

---

## 1. Scorecard Executivo

### Gate de Lançamento: `<🔴 BLOQUEADO | 🟡 COM RESSALVAS | 🟢 SEM BLOQUEADORES CONHECIDOS>`
`<uma frase justificando: ex. "2 achados P0 (itens 09 e 42)">`

| Pilar | Score Técnico | Cobertura | PASS | PARTIAL | FAIL | MANUAL_CHECK | N/A |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **1. Segurança da Aplicação (01–10)** | `XX%` | `XX%` | 0 | 0 | 0 | 0 | 0 |
| **2. LGPD e Privacidade (11–20)** | `XX%` | `XX%` | 0 | 0 | 0 | 0 | 0 |
| **3. CDC, Consumo, Licenças e IA (21–30)** | `XX%` | `XX%` | 0 | 0 | 0 | 0 | 0 |
| **4. Operações e Governança (31–40)** | `XX%` | `XX%` | 0 | 0 | 0 | 0 | 0 |
| **5. Riscos de IA e Proteção de Menores (41–43)** | `XX%` | `XX%` | 0 | 0 | 0 | 0 | 0 |
| **TOTAL GERAL** | **`XX%`** | **`XX%`** | **0** | **0** | **0** | **0** | **0** |

*Fórmulas:* `Score Técnico = ((PASS + 0.5 * PARTIAL) / (PASS + PARTIAL + FAIL)) * 100`
e `Cobertura = (PASS + PARTIAL + FAIL) / (total - N/A) * 100`.
Itens `MANUAL_CHECK` e `N/A` ficam fora do denominador técnico; a Cobertura
mostra quanto do aplicável foi de fato verificado. Score alto com cobertura
baixa significa "pouco verificado", não "conforme".

**Resumo de Severidade:** `P0 Crítico: X` | `P1 Alto: X` | `P2 Médio: X` | `P3 Baixo: X`

---

## 2. Achados Críticos e Altos (`P0` e `P1`)

> Liste primeiro todos os achados `P0`, seguidos pelos `P1`. Sempre inclua
> arquivo e linha (`caminho/arquivo:linha`) e nunca exponha secrets reais.

### `[P0]` Item XX — `<Título do Requisito>`
- **Status:** `FAIL` (ou `PARTIAL`)
- **Evidência (`Código/Config` | `Comando` | `Interface/Documento` | `Declaração do responsável`):** `<arquivo:linha ou trecho sanitizado>`
- **Também afeta (referência, sem dupla contagem):** `<itens relacionados ou "—">`
- **Risco (Técnico / Jurídico):** `<impacto concreto de exploração, vazamento, LGPD ou CDC>`
- **Ação Corretiva Recomendada:** `<passo objetivo para corrigir>`

---

## 3. Achados Médios e Baixos (`P2` e `P3`)

### `[P2]` Item XX — `<Título do Requisito>`
- **Status:** `PARTIAL` (ou `FAIL`)
- **Evidência:** `<arquivo:linha>`
- **Risco / Lacuna:** `<descrição curta>`
- **Ação Corretiva Recomendada:** `<passo objetivo>`

---

## 4. Matriz Completa dos 43 Requisitos

*(Em auditoria parcial, preencha apenas os pilares auditados e indique os demais como `Fora do escopo`.)*

| # | Requisito | Pilar | Status | Severidade | Evidência / Observação |
| :---: | :--- | :--- | :---: | :---: | :--- |
| 01 | Autenticação Segura | Segurança | — | — | — |
| 02 | Controle de Acesso | Segurança | — | — | — |
| 03 | Criptografia de Dados | Segurança | — | — | — |
| 04 | HTTPS / TLS | Segurança | — | — | — |
| 05 | Hashing de Senhas | Segurança | — | — | — |
| 06 | SQL Injection | Segurança | — | — | — |
| 07 | XSS / CSRF | Segurança | — | — | — |
| 08 | Rate Limiting | Segurança | — | — | — |
| 09 | Proteção de APIs | Segurança | — | — | — |
| 10 | Auditoria de Dependências | Segurança | — | — | — |
| 11 | Política de Privacidade | LGPD | — | — | — |
| 12 | Bases Legais | LGPD | — | — | — |
| 13 | Minimização de Dados | LGPD | — | — | — |
| 14 | Finalidades Documentadas | LGPD | — | — | — |
| 15 | Gestão de Consentimento | LGPD | — | — | — |
| 16 | Política de Cookies | LGPD | — | — | — |
| 17 | Direitos dos Titulares | LGPD | — | — | — |
| 18 | Exclusão de Dados | LGPD | — | — | — |
| 19 | Retenção de Dados | LGPD | — | — | — |
| 20 | Contratos com Operadores | LGPD | — | — | — |
| 21 | Termos de Uso | CDC & IA | — | — | — |
| 22 | Transparência de Preços | CDC & IA | — | — | — |
| 23 | Cobranças Transparentes | CDC & IA | — | — | — |
| 24 | Cancelamento de Assinaturas | CDC & IA | — | — | — |
| 25 | Política de Reembolso | CDC & IA | — | — | — |
| 26 | Identificação do Fornecedor | CDC & IA | — | — | — |
| 27 | Publicidade Transparente | CDC & IA | — | — | — |
| 28 | Depoimentos Autênticos | CDC & IA | — | — | — |
| 29 | Licenças de Uso | CDC & IA | — | — | — |
| 30 | Transparência sobre IA | CDC & IA | — | — | — |
| 31 | Backups Automatizados | Operações | — | — | — |
| 32 | Logs Seguros | Operações | — | — | — |
| 33 | Monitoramento de Ameaças | Operações | — | — | — |
| 34 | Resposta a Incidentes | Operações | — | — | — |
| 35 | Notificação de Incidentes | Operações | — | — | — |
| 36 | Testes de Segurança | Operações | — | — | — |
| 37 | Revisão de Código | Operações | — | — | — |
| 38 | Privilégios Administrativos | Operações | — | — | — |
| 39 | Gestão de Vulnerabilidades | Operações | — | — | — |
| 40 | Auditoria de Conformidade | Operações | — | — | — |
| 41 | Prompt Injection e Vazamento via LLM | IA & Menores | — | — | — |
| 42 | Agência e Ferramentas de IA | IA & Menores | — | — | — |
| 43 | Proteção de Crianças e Adolescentes (ECA Digital) | IA & Menores | — | — | — |

---

## 5. Suboperadores / Terceiros Detectados no Código

*(Útil para validar os itens 11, 16, 20 e 43 — Política de Privacidade, Cookies, Operadores e publicidade para menores.)*

- **Hospedagem / Banco / Auth:** `<lista observada>`
- **Provedores de IA / LLM:** `<lista observada>`
- **Pagamentos:** `<lista observada>`
- **Analytics / Pixels / E-mail / Monitoramento:** `<lista observada>`

---

## 6. Perguntas de Validação (`MANUAL_CHECK`)

> Inclua **apenas** os itens aplicáveis cujo status ficou `MANUAL_CHECK`
> porque dependem de processos externos, contratos ou painel cloud. Após as
> respostas, reclassifique com evidência `Declaração do responsável (data)` e
> recalcule score, cobertura e gate.

1. **[Item XX — `<Nome>`]:** `<pergunta objetiva>`

---

## 7. Plano de Remediação Priorizado

### Fase 1 — Bloqueadores Imediatos (`P0`)
- [ ] `<Ação + arquivo/item>`

### Fase 2 — Curto Prazo / Pré-Lançamento (`P1`)
- [ ] `<Ação + arquivo/item>`

### Fase 3 — Endurecimento e Governança (`P2` / `P3`)
- [ ] `<Ação + arquivo/item>`
