# Pilar 3 — Código de Defesa do Consumidor, Licenças e IA (Itens 21 a 30)

Guia de auditoria técnica e jurídica preventiva para os 10 requisitos de
relações de consumo, propriedade intelectual e transparência de IA.
Referência principal: **CDC — Lei nº 8.078/1990**, **Decreto do E-commerce nº
7.962/2013**, **LGPD Art. 20º** e **Lei de Direitos Autorais / Software**.

> [!NOTE]
> **Aplicabilidade do CDC (Passo 0).** Os itens 21–28 pressupõem relação de
> consumo (usuário final pessoa física ou destinatário final vulnerável). Em
> produto **exclusivamente B2B**, o CDC tem aplicação limitada: avalie caso a
> caso, reduza a severidade ou marque `N/A` **com justificativa**, e lembre que
> Termos, preços claros e identificação do fornecedor continuam sendo boas
> práticas contratuais. Na dúvida (ex.: plano individual vendido a
> profissionais autônomos), trate como B2C.

---

## 21. Termos de Uso
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** CDC Arts. 46º, 51º (cláusulas abusivas nulas) e Marco Civil da Internet
- **O que inspecionar no código/UI:**
  - Rota acessível (`/termos`, `/termos-de-uso`, `/terms`) linkada no rodapé, cadastro e checkout.
  - Registro de aceite (versão dos Termos + timestamp + userId) no backend ao criar conta/assinar.
  - **Cláusulas de risco no Brasil (CDC Art. 51º):** isenção total e absoluta de responsabilidade por falha do próprio serviço pago, alteração unilateral de preço sem aviso, foro exclusivo no exterior para consumidor brasileiro pessoa física, ou placeholders não preenchidos.
- **Critérios:**
  - `PASS`: Termos publicados em português claro, adequados ao escopo real do app, sem cláusulas flagrantemente abusivas/placeholders, e aceite versionado registrado no banco.
  - `PARTIAL`: Termos publicados, mas sem registro de aceite/versão no backend ou copiados de modelo estrangeiro sem adaptação ao CDC.
  - `FAIL`: Ausentes, link quebrado (404), texto placeholder ou cláusulas que violam frontalmente direitos básicos do consumidor.
- **Severidade padrão (se FAIL):** `P1`

---

## 22. Transparência de Preços
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** CDC Arts. 6º, III e 31º (oferta clara, precisa e ostensiva) + Decreto 7.962/2013 Art. 2º, III e IV
- **O que inspecionar no código/UI:**
  - Componentes de pricing/planos e checkout: preço total visível em moeda clara (R$/BRL no público BR), periodicidade (mensal/anual), taxas adicionais, e limites reais (créditos, tokens, usuários, modelos).
  - Trials ("teste grátis"): informar explicitamente valor após o fim do período gratuito, data da primeira cobrança e se exige cartão antes.
  - Evitar "letras miúdas" ou divergência entre valor anunciado na landing page e valor cobrado na chamada da API de checkout (ex.: Stripe/Asaas/Mercado Pago price ID).
- **Critérios:**
  - `PASS`: Preços, periodicidade, limites de uso/IA e condições de renovação/trial claros e consistentes entre UI e backend de checkout.
  - `PARTIAL`: Preço exibido, mas faltam limites claros de uso/créditos de IA ou aviso explícito de conversão automática após trial.
  - `FAIL`: Preço oculto até o pagamento final, divergência entre valor exibido na UI e cobrado no gateway, ou "grátis" enganoso com cobrança automática não informada.
  - `N/A`: Aplicação 100% gratuita sem planos pagos, créditos ou assinaturas.
- **Severidade padrão (se FAIL):** `P0` (divergência de valor / cobrança surpresa) ou `P1` (falta de clareza nos limites/trial)

---

## 23. Cobranças Transparentes
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** CDC Arts. 39º, V e 42º (repetição de indébito em dobro por cobrança indevida) + Decreto 7.962/2013 Art. 4º
- **O que inspecionar no código/UI:**
  - Resumo completo antes da confirmação final do pagamento (plano, valor, recorrência, impostos/taxas se houver).
  - Histórico de faturas/recibos acessível ao usuário (portal do cliente ou tela de faturamento) e envio de confirmação por e-mail.
  - **Idempotência e webhooks:** rotas de criação de cobrança/assinatura e webhooks de pagamento (`invoice.paid`, `checkout.session.completed`, etc.) tratam duplicidades com `idempotencyKey` / registro único de evento para evitar cobrança em duplicidade.
- **Critérios:**
  - `PASS`: Resumo pré-compra claro, acesso a faturas/comprovantes e proteção contra cobrança duplicada no backend.
  - `PARTIAL`: Gateway gerencia recibos, mas falta histórico acessível na UI ou falta idempotência explícita em eventos críticos de webhook/cobrança.
  - `FAIL`: Cobrança recorrente sem aviso claro de renovação automática, ou falha técnica permitindo cobrança dupla por clique repetido/webhook duplicado.
  - `N/A`: Aplicação sem monetização/cobrança.
- **Severidade padrão (se FAIL):** `P0` (cobrança duplicada/oculta) ou `P1`

---

## 24. Cancelamento de Assinaturas
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** CDC Arts. 6º, IV, 39º e 51º, IV (práticas e cláusulas abusivas que dificultam a rescisão) e boa-fé objetiva. **Não confundir** com o Decreto 7.962/2013 Art. 5º, que trata do **direito de arrependimento** (item 25) — ele garante que o arrependimento possa ser exercido pela mesma ferramenta usada na contratação, e serve como parâmetro de boa prática para o cancelamento, mas não é a regra geral de cancelamento de assinaturas.
- **O que inspecionar no código/UI:**
  - Fluxo de autoatendimento na conta do usuário (ex.: botão "Cancelar assinatura" ou acesso direto ao Stripe Billing Portal / rota de cancelamento) sem exigir ligação telefônica, abertura de chamado obrigatório ou múltiplos obstáculos (*dark patterns*).
  - Backend atualiza status da assinatura no gateway (`cancel_at_period_end` ou imediato) e sincroniza webhook de cancelamento corretamente, informando ao usuário até quando o acesso permanece ativo.
- **Critérios:**
  - `PASS`: Cancelamento autoatendido claro dentro do app, com confirmação imediata e sincronização correta com gateway/webhook.
  - `PARTIAL`: Botão/portal existe, mas o webhook de atualização de status no app ou feedback de data de término está incompleto.
  - `FAIL`: Contratação online sem opção online de cancelamento (obriga mandar WhatsApp/e-mail manual, ligar ou passar por retenção obrigatória), cancelamento escondido, ou botão quebrado.
  - `N/A`: Sem assinaturas recorrentes (ex.: app gratuito ou apenas compra avulsa única — verificar item 25).
- **Severidade padrão (se FAIL):** `P0`

---

## 25. Política de Reembolso
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** CDC Art. 49º (**Direito de Arrependimento de 7 dias** em contratações fora do estabelecimento comercial / online, com devolução integral imediata)
- **O que inspecionar no código/UI:**
  - Política de Reembolso explícita (em `/reembolso` ou seção dedicada dos Termos/Pricing) respeitando o mínimo legal de **7 dias** contados da contratação ou do recebimento, para compras online por consumidor no Brasil (Decreto 7.962/2013 Art. 5º: informar de forma clara os meios para exercer o arrependimento, inclusive pela mesma ferramenta da contratação).
  - **Compras dentro de app mobile (App Store / Google Play):** o reembolso passa pelas regras da loja, mas o fornecedor continua responsável perante o consumidor brasileiro — a política deve explicar o caminho.
  - Canal claro ou fluxo no app para solicitar reembolso; se houver webhooks de `charge.refunded` / estorno, verificar se o sistema revoga créditos/acesso corretamente sem quebrar a conta.
  - **Sinal de alerta em apps feitos com IA:** cláusula "Não oferecemos reembolso em nenhuma hipótese / No refunds" em serviço B2C brasileiro (nula perante o Art. 49º do CDC).
- **Critérios:**
  - `PASS`: Política compatível com CDC Art. 49º (7 dias), canal fácil de solicitação visível e tratamento técnico de estorno no backend.
  - `PARTIAL`: Política existe e respeita 7 dias, mas falta tratamento de evento de reembolso no webhook ou visibilidade antes da compra.
  - `FAIL`: Ausência de política de reembolso em app pago ou cláusula proibitiva ("sem reembolso em nenhuma hipótese") violando CDC Art. 49º.
  - `N/A`: Aplicação sem pagamentos/vendas.
- **Severidade padrão (se FAIL):** `P1`

---

## 26. Identificação do Fornecedor
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** **Decreto nº 7.962/2013 Art. 2º, I e II** e CDC Art. 31º
- **O que inspecionar no código/UI:**
  - Presença visível em local ostensivo (rodapé do site/app, página de contato/sobre ou topo dos Termos/Privacidade) de:
    1. Nome empresarial / Razão Social (ou nome completo se PF);
    2. **CNPJ** (ou CPF);
    3. Endereço físico e endereço eletrônico (e-mail/canal de atendimento SAC).
  - **Armadilha clássica:** apps SaaS feitos com IA têm apenas um e-mail `contato@app.com` (ou nenhum dado) e zero menção a CNPJ/Razão Social/endereço.
- **Critérios:**
  - `PASS`: Razão Social/Nome, CNPJ/CPF, endereço físico e canal eletrônico de atendimento visíveis no site/app sem placeholders.
  - `PARTIAL`: Tem e-mail/SAC e nome fantasia, mas falta CNPJ ou endereço físico.
  - `FAIL`: Nenhuma identificação jurídica do fornecedor responsável pelo serviço/loja.
  - `N/A`: Projeto puramente interno/educacional sem oferta comercial ao público (se for publicado comercialmente, é aplicável).
- **Severidade padrão (se FAIL):** `P1`

---

## 27. Publicidade Transparente
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** CDC Arts. 36º e 37º (proibição de publicidade enganosa, abusiva ou oculta)
- **O que inspecionar no código/UI:**
  - Textos comerciais da landing page e app: promessas absolutas ou enganosas geradas por IA ("100% de precisão", "resultados garantidos", "substitui advogado/médico", "aprovado pelo órgão X" sem lastro).
  - Contadores regressivos falsos (timer que reinicia a cada refresh com `setInterval` fixo), "apenas 2 vagas restantes" hardcoded, ou selos de confiança/certificação falsos (SOC2, ISO, ANPD, Reclame Aqui) colocados por template de IA sem certificação real.
  - Identificação clara de conteúdo patrocinado/anúncios se o sistema exibir recomendações comerciais.
- **Critérios:**
  - `PASS`: Claims de produto objetivos e verificáveis, sem urgência/escassez artificial hardcoded nem selos não comprovados.
  - `PARTIAL`: Copy geral honesta, mas contém afirmações exageradas de acurácia de IA sem qualificação ou necessita confirmação de lastro para números divulgados (ex.: "10.000 usuários").
  - `FAIL`: Timers de escassez fake hardcoded no código, selos falsos de certificação/segurança, ou promessas enganosas/ilegais.
- **Severidade padrão (se FAIL):** `P1`
- **Pergunta guiada (se `MANUAL_CHECK` ou dúvida de lastro):** *"Os números, métricas de resultado e eventuais selos/parceiros exibidos na landing page são reais e comprováveis caso questionados?"*

---

## 28. Depoimentos Autênticos
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** CDC Art. 37º §1º (publicidade enganosa por indução ao erro)
- **O que inspecionar no código/UI:**
  - Inspecionar componentes de `Testimonials`, `Reviews`, `SocialProof`, `Depoimentos` na landing page.
  - **Armadilha #1 de apps gerados por IA:** listas hardcoded com nomes fictícios ("João Silva, CEO da TechBrasil", "Maria Oliveira, CTO", "Sarah Johnson"), fotos genéricas de banco de imagens/Unsplash, avaliações `5.0` inventadas ou logos de empresas ("Google", "Nubank", "iFood") colocados como clientes sem serem clientes reais.
- **Critérios:**
  - `PASS`: Depoimentos vêm de base verificada/autorizada ou não há seção de depoimentos fictícios no projeto.
  - `PARTIAL`: Há depoimentos em código/CMS cujo vínculo real e autorização de uso de nome/imagem precisam de confirmação do responsável.
  - `FAIL`: Evidência clara de depoimentos sintéticos/placeholder/nomes clichês gerados por IA ou logos de grandes empresas usados sem autorização.
  - `N/A`: Aplicação não exibe depoimentos, avaliações ou logotipos de clientes.
- **Severidade padrão (se FAIL):** `P1`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Todos os depoimentos, avaliações e logos de clientes encontrados no código são reais e possuem autorização de divulgação?"*

---

## 29. Licenças de Uso
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** Lei nº 9.609/1998 (Lei de Software), Lei nº 9.610/1998 (Direitos Autorais) e licenciamento Open Source
- **O que inspecionar no código/UI:**
  - Presença de arquivo `LICENSE` (se código aberto/distribuído) e campo `license` no `package.json`.
  - Dependências com licenças copyleft fortes (`GPL`, `AGPL`) dentro de SaaS proprietário fechado (risco de violação de licença em distribuição/rede).
  - Termos de Uso definindo claramente: (a) licença de uso do software pelo usuário, (b) titularidade/direito de uso comercial dos **conteúdos gerados por IA** (outputs) e restrições sobre engenharia reversa/uso indevido.
  - Atribuição ou licença válida para fontes, ícones, imagens ou modelos open-weights (ex.: Llama/Flux/SD) embutidos.
- **Critérios:**
  - `PASS`: Sem conflito evidente de licenças copyleft, ativos/modelos compatíveis e regras de licença do app + outputs de IA definidas nos Termos.
  - `PARTIAL`: Sem conflito nas dependências, mas Termos não tratam direitos sobre outputs de IA ou falta checar licença de assets/modelos específicos.
  - `FAIL`: Uso de dependência/modelo restritivo (`AGPL`, licença apenas não-comercial) em produto comercial sem conformidade, ou ausência total de licença de uso nos Termos.
- **Severidade padrão (se FAIL):** `P2` (`P1` se violação comercial direta de licença restritiva)

---

## 30. Transparência sobre IA
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** CDC Art. 6º, III (informação adequada), LGPD Art. 20º (revisão de decisões automatizadas) e boas práticas de governança de IA. **Em tramitação:** o PL 2338/2023 (Marco Legal da IA) foi aprovado no Senado e está na Câmara dos Deputados — verifique o status atual antes de citá-lo como obrigação. Se houver usuários na União Europeia, o EU AI Act tem obrigações próprias de transparência (fora do escopo desta skill; apenas sinalize).
- **O que inspecionar no código/UI:**
  - **Identificação clara:** O usuário é informado de forma explícita na UI quando está conversando com um agente/bot de IA ou consumindo conteúdo/análise gerada por IA (não simular atendimento humano quando é bot).
  - **Aviso de limitações:** Em saídas de IA, aviso visível de que a IA pode cometer erros/alucinações e necessita validação humana.
  - **Domínios de alto risco (saúde, jurídico, financeiro, crédito, RH):** Disclaimers ostensivos de que o sistema não substitui profissional habilitado e, quando houver decisão automatizada que afete direitos/interesses (crédito, seleção, bloqueio de conta), caminho documentado/funcional para **revisão humana (LGPD Art. 20º)**.
  - **Marcação/proveniência:** Para geração de mídia sintética (imagem/áudio/vídeo), indicação/metadado de conteúdo gerado por IA para evitar fraude/deepfake.
- **Critérios:**
  - `PASS`: Interface identifica claramente uso de IA, informa limitações/risco de erro, inclui disclaimer setorial quando aplicável e prevê revisão humana se houver decisão automatizada.
  - `PARTIAL`: Informa que usa IA em marketing/Termos, mas falta aviso contextual na interface de chat/resultado ou falta revisão humana em decisão automatizada.
  - `FAIL`: Bot se passa por humano sem identificação, sistema dá orientação médica/jurídica/financeira gerada por IA sem disclaimer, ou toma decisões automatizadas (ex.: score/banimento) sem transparência nem revisão.
  - `N/A`: O sistema não utiliza nenhum recurso de IA generativa, preditiva ou decisão automatizada.
- **Severidade padrão (se FAIL):** `P1` (`P0` se emular humano enganosamente ou tomar decisão automatizada crítica sem revisão/disclaimer em saúde/finanças/jurídico)
