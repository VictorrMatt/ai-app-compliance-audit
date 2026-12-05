# Pilar 2 — LGPD e Privacidade (Itens 11 a 20)

Guia de auditoria técnica e documental para os 10 requisitos de privacidade.
Referência principal: **LGPD — Lei nº 13.709/2018** e normativas da **ANPD**.

> [!NOTE]
> **Agentes de tratamento de pequeno porte (Resolução CD/ANPD nº 2/2022).**
> Microempresas, empresas de pequeno porte, startups e pessoas naturais/entes
> despersonalizados que tratam dados com fins econômicos podem: (a) não indicar
> encarregado, **desde que** disponibilizem canal de comunicação com titulares e
> com a ANPD; e (b) ter **prazo em dobro** para atender titulares e para comunicar
> incidentes. Esses benefícios **não se aplicam** a quem realiza tratamento de
> alto risco (critérios dos arts. 3º e 4º da Resolução — ex.: larga escala ou
> impacto significativo **combinados** com tecnologia emergente/inovadora,
> decisões automatizadas, dados sensíveis ou de crianças/idosos). Apps de IA
> podem cair nessa exceção: registre a premissa adotada no Passo 0.

---

## 11. Política de Privacidade
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 6º, VI (Transparência) e Art. 9º
- **O que inspecionar no código/UI:**
  - Rota e página dedicada acessível sem login (ex.: `/privacidade`, `/politica-de-privacidade`, `/privacy`) linkada no rodapé, cadastro e checkout.
  - Conteúdo mínimo: identificação do controlador (nome/razão social e CNPJ/CPF), tipos de dados coletados, finalidades, bases legais, compartilhamento com terceiros/operadores (incluindo provedores de IA), transferência internacional, direitos do titular, identidade e contato do Encarregado (LGPD Art. 41 e Res. CD/ANPD nº 18/2024) **ou**, para agente de pequeno porte dispensado, o canal de comunicação equivalente, e data da última atualização.
  - **Sinal de alerta em apps feitos com IA:** texto genérico em inglês copiado de template americano (mencionando apenas CCPA/Delaware sem LGPD), `[SEU EMAIL AQUI]`, `[NOME DA EMPRESA]` ou Lorem Ipsum.
- **Critérios:**
  - `PASS`: Página publicada no app, acessível nos pontos de coleta e contendo todos os elementos obrigatórios da LGPD em português claro e sem placeholders.
  - `PARTIAL`: Página existe, mas está incompleta (sem encarregado nem canal equivalente, sem menção a IA/operadores ou link ausente no fluxo de cadastro).
  - `FAIL`: Inexistente, link quebrado (404), texto placeholder/Lorem Ipsum ou incompatível com os dados reais coletados pelo sistema.
- **Severidade padrão (se FAIL):** `P1`

---

## 12. Bases Legais
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 7º (dados comuns) e Art. 11º (dados sensíveis) e Art. 14º (crianças/adolescentes)
- **O que inspecionar no código/UI:**
  - Mapear quais dados pessoais e dados sensíveis (saúde, biometria, opinião política, religião, etc.) o schema e os formulários coletam.
  - Verificar se há mapeamento/documentação (ROPA / Política de Privacidade) atribuindo base legal válida a cada operação (execução de contrato, consentimento, obrigação legal, legítimo interesse).
  - Se houver indício de público menor de idade ou dado sensível (ex.: app de saúde/psicologia/educação), checar se há fluxo específico (consentimento destacado / parental). Obrigações do ECA Digital para menores são avaliadas no item `43`.
- **Critérios:**
  - `PASS`: Dados coletados têm base legal clara e compatível documentada (inclusive para dados sensíveis/IA).
  - `PARTIAL`: Política cita bases legais genericamente, mas não cobre novos fluxos (ex.: envio de dados a API de IA ou analytics) ou coleta sensível sem distinção.
  - `FAIL`: Coleta de dados sensíveis/menores ou tratamento sem qualquer base legal identificável ou com base inválida (ex.: usar "execução de contrato" para spam de marketing).
  - `MANUAL_CHECK`: Código coleta dados comuns com política básica, mas falta confirmar se a empresa mantém registro interno (ROPA/mapeamento de bases legais).
- **Severidade padrão (se FAIL):** `P1`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Vocês mantêm um mapeamento interno (ROPA ou planilha de inventário) associando cada dado coletado no sistema à respectiva base legal da LGPD (ex.: execução de contrato, consentimento, obrigação legal)?"*

---

## 13. Minimização de Dados
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** LGPD Art. 6º, III (Necessidade)
- **O que inspecionar no código/UI:**
  - Schema do banco (`schema.prisma`, migrations SQL, tipos Firestore) e formulários de onboarding/cadastro.
  - Verificar campos obrigatórios injustificados para a função do app (ex.: exigir CPF, RG, endereço completo, telefone ou data de nascimento em um SaaS de notas gratuito que não emite nota fiscal).
  - **Específico de IA:** Inspecionar payloads enviados às APIs de LLM (`openai`, `anthropic`, `@google/genai`): o sistema envia `email`, `cpf`, `telefone`, `userId` real ou objeto inteiro do usuário no prompt quando o modelo não precisa disso?
- **Critérios:**
  - `PASS`: Apenas dados estritamente necessários são exigidos nos formulários e enviados a serviços de IA/terceiros.
  - `PARTIAL`: Cadastro é enxuto, mas envia metadados/PII desnecessários para analytics ou prompts de IA.
  - `FAIL`: Formulários exigem dados sensíveis/documentos sem necessidade operacional, ou prompts de IA recebem PII completo sem necessidade nem anonimização.
- **Severidade padrão (se FAIL):** `P1`

---

## 14. Finalidades Documentadas
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 6º, I (Finalidade) e II (Adequação) e Art. 9º, I
- **O que inspecionar no código/UI:**
  - Nos pontos de coleta (cadastro, upload de arquivos, chat de IA, formulários de lead), o usuário sabe para que o dado será usado.
  - Verificar se dados coletados para uma finalidade não estão sendo reutilizados silenciosamente (ex.: usar prompts/arquivos de clientes para treinar/ajustar modelos próprios ou alimentar listas comerciais sem transparência).
- **Critérios:**
  - `PASS`: Finalidades específicas, explícitas e consistentes entre UI, código e Política de Privacidade.
  - `PARTIAL`: Finalidades descritas apenas de forma genérica ("melhorar a experiência") sem detalhar uso por IA/terceiros.
  - `FAIL`: Coleta sem informar finalidade ou uso oculto incompatível com o informado ao usuário.
- **Severidade padrão (se FAIL):** `P1`

---

## 15. Gestão de Consentimento
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** LGPD Art. 8º (Consentimento livre, informado e inequívoco, por escrito ou outro meio que demonstre a manifestação)
- **O que inspecionar no código/UI:**
  - Checkboxes de marketing, comunicações promocionais, cookies não essenciais ou uso de dados para treinamento de IA: **devem vir desmarcados por padrão** (opt-in explícito, nunca pré-marcado) e separados dos Termos de Uso obrigatórios (sem venda casada de consentimento).
  - Persistência de prova de consentimento no banco: `consentGiven`, `consentTimestamp`, `policyVersion` (e contexto/escopo).
  - Mecanismo funcional na conta/rodapé/e-mail para **revogar consentimento** a qualquer momento.
- **Critérios:**
  - `PASS`: Consentimentos opcionais são granulares, desmarcados por padrão, registrados com timestamp/versão no backend e revogáveis pelo usuário.
  - `PARTIAL`: Há checkbox na UI, mas não grava versão/timestamp no banco ou não oferece tela simples de revogação.
  - `FAIL`: Checkbox pré-marcado, consentimento acoplado obrigatoriamente aos Termos para marketing/tracking, ou ausência de coleta onde consentimento é exigido.
  - `N/A`: Sistema não realiza nenhuma atividade dependente de consentimento (ex.: sem cookies não essenciais, sem marketing, sem uso opcional de dados).
- **Severidade padrão (se FAIL):** `P1`

---

## 16. Política de Cookies
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** LGPD Art. 7º e Guia Orientativo de Cookies e Proteção de Dados Pessoais da ANPD
- **O que inspecionar no código/UI:**
  - Verificar scripts de terceiros no layout/HTML (`Google Analytics / gtag`, `GTM`, `Meta Pixel / fbq`, `Hotjar`, `Microsoft Clarity`, `PostHog`, `Mixpanel`, `TikTok Pixel`, `Intercom`).
  - **Regra crítica (ANPD):** Scripts/cookies não essenciais (analytics, publicidade, replay de sessão) **não podem disparar automaticamente no carregamento antes da escolha do usuário**.
  - Banner de cookies com opção clara de **Aceitar**, **Rejeitar não essenciais** (com facilidade equivalente) e **Gerenciar preferências**, além de página/seção de Política de Cookies explicando categorias e prazos.
- **Critérios:**
  - `PASS`: Ou o app usa apenas cookies estritamente necessários (e informa isso), ou bloqueia rastreadores não essenciais até o consentimento explícito com botão de rejeição acessível e política dedicada.
  - `PARTIAL`: Existe banner de cookies e página de política, mas scripts de analytics/pixel disparam no `layout`/`head` antes do aceite ou falta botão direto de rejeitar.
  - `FAIL`: Dispara pixels/analytics não essenciais sem qualquer banner, aviso ou opção de recusa.
- **Severidade padrão (se FAIL):** `P1`

---

## 17. Direitos dos Titulares
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 18º (confirmação, acesso, correção, anonimização/bloqueio/eliminação, portabilidade, informação sobre compartilhamento e revogação)
- **O que inspecionar no código/UI:**
  - Funcionalidades na conta do usuário: edição de dados cadastrais (correção), visualização/exportação de dados em formato legível como JSON/CSV (acesso/portabilidade).
  - Canal claro e funcional (ex.: e-mail do Encarregado ou formulário específico de Privacidade) publicado na Política de Privacidade para atendimento de requisições (Art. 19º: formato simplificado imediatamente, ou declaração completa em até 15 dias; **prazo em dobro** para agente de pequeno porte fora das hipóteses de alto risco).
- **Critérios:**
  - `PASS`: Usuário consegue corrigir/exportar dados ou acionar canal dedicado de privacidade visível e documentado, com fluxo operacional definido.
  - `PARTIAL`: Há edição de perfil e e-mail genérico de suporte, mas sem exportação/portabilidade nem canal/procedimento claro para requisições LGPD.
  - `FAIL`: Sem meios para o titular exercer direitos (nem autoatendimento, nem canal funcional de Encarregado/DPO).
- **Severidade padrão (se FAIL):** `P1`

---

## 18. Exclusão de Dados
- **Tipo de verificação:** `Técnico`
- **Base legal/técnica:** LGPD Art. 18º, IV e VI e Art. 16º; **App Store (Apple) e Google Play** exigem exclusão de conta iniciável dentro do próprio app quando o app permite criar conta
- **O que inspecionar no código/UI:**
  - Fluxo acessível para o titular pedir a exclusão: autoatendimento na conta ("Excluir minha conta e dados", com reautenticação ou confirmação explícita) **ou** canal de privacidade funcional com procedimento definido. A LGPD não exige botão; as lojas de apps exigem o fluxo dentro do app mobile.
  - Backend executa exclusão real (`DELETE` em cascata) ou anonimização irreversível cobrindo **todos os repositórios do usuário**: tabelas relacionais, arquivos em Storage (S3/Supabase Storage/Firebase Storage), **índices vetoriais/embeddings e histórico de chats de IA**, e descarte/revogação em integrações externas (Stripe customer/Auth provider).
  - **Sinal de alerta:** botão no frontend que apenas faz logout ou marca `deletedAt = now()` mantendo todo o PII ativo indefinidamente sem rotina de expurgo nem justificativa legal.
- **Critérios:**
  - `PASS`: Fluxo completo UI -> API -> banco/storage/vetores/auth executando exclusão ou anonimização irreversível (preservando apenas o mínimo exigido por lei, se aplicável).
  - `PARTIAL`: Exclui usuário da tabela principal, mas deixa órfãos arquivos em storage, histórico de prompts/embeddings ou registro no provedor de auth.
  - `FAIL`: Nenhum meio (nem autoatendimento, nem canal com procedimento) para solicitar exclusão; endpoint que apenas simula/desativa visualmente sem apagar ou anonimizar; ou app mobile com criação de conta sem exclusão iniciável no app.
  - `N/A`: Aplicação 100% anônima e sem persistência de dados pessoais (ex.: stateless client-side).
- **Severidade padrão (se FAIL):** `P1` (`P0` se botão promete exclusão imediata e não faz nada)

---

## 19. Retenção de Dados
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Art. 15º e Art. 16º (término do tratamento e eliminação) + Marco Civil da Internet (Art. 15º — logs de acesso de aplicação por 6 meses para provedores de aplicação)
- **O que inspecionar no código/UI:**
  - Existência de política/tabela de prazos de retenção por categoria de dado (contas inativas, histórico de chats de IA, arquivos enviados, logs de acesso, dados fiscais).
  - Presença técnica de jobs/cron/TTL (`pg_cron`, Vercel Cron, BullMQ, S3 Lifecycle Rules, Supabase scheduled Edge Functions) que removam ou anonimizem dados expirados.
- **Critérios:**
  - `PASS`: Prazos de retenção definidos por categoria e mecanismos automatizados (TTL/cron/lifecycle) implementados no código/infra.
  - `PARTIAL`: Prazos descritos na Política de Privacidade, mas sem automação de limpeza no código/infra.
  - `FAIL`: Dados (chats, uploads, logs com PII, contas deletadas) acumulam indefinidamente sem prazo nem mecanismo de descarte.
  - `MANUAL_CHECK`: Caso os TTLs estejam configurados diretamente em console cloud/lifecycle fora do repositório.
- **Severidade padrão (se FAIL):** `P2`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Existem prazos de retenção definidos para histórico de prompts, uploads e contas inativas, com rotina automática (TTL/cron/lifecycle) no banco ou storage para expurgo?"*

---

## 20. Contratos com Operadores
- **Tipo de verificação:** `Híbrido (Código + Evidência)`
- **Base legal/técnica:** LGPD Arts. 39º e 42º (Controlador e Operador) e Art. 33º (Transferência Internacional de Dados — Resolução CD/ANPD nº 19/2024)
- **O que inspecionar no código/UI:**
  - Inventariar automaticamente pelo código **todos os suboperadores/terceiros** que recebem dados (cloud hosting, banco, Auth, APIs de LLM como OpenAI/Anthropic/Gemini/Groq, gateway de pagamento, serviço de e-mail, analytics/monitoramento).
  - **Específico de IA:** Verificar se o código usa API paga/empresarial com política de **não treinamento sobre dados de clientes** (zero-data-retention / opt-out de treino) ou se está enviando PII em planos gratuitos/consumer que treinam modelos por padrão.
  - Verificar se a Política de Privacidade informa transferência internacional (maioria dos provedores de IA/cloud está nos EUA).
- **Critérios:**
  - `PASS`: Inventário de operadores refletido na Política (incluindo transferência internacional), uso de APIs de IA sem treinamento padrão confirmado, e DPAs assinados/aceitos confirmados pelo usuário.
  - `PARTIAL`: APIs enterprise/pagas usadas corretamente, mas operadores/transferência internacional omitidos na Política ou DPAs ainda não confirmados.
  - `FAIL`: Uso de endpoint/chave que permite treinamento com PII dos usuários sem base/aviso, ou envio silencioso de PII para terceiros não listados.
  - `MANUAL_CHECK`: Após listar os operadores detectados no código, confirmar aceite dos DPAs e cláusulas de transferência internacional.
- **Severidade padrão (se FAIL):** `P1`
- **Pergunta guiada (se `MANUAL_CHECK`):** *"Para os provedores detectados no código (cloud, banco, pagamento, e-mail e APIs de IA), vocês formalizaram/aceitaram os respectivos DPAs (Data Processing Agreements) e configuraram opt-out de treinamento de modelos nos provedores de IA?"*
