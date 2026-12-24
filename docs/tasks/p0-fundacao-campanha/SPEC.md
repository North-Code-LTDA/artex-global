# p0-fundacao-campanha — Fundação de campanha (P0)

> Revisão v2 — 2026-12-24 — incorpora os ajustes do gate de aprovação condicionada.
> Status: aguardando **aprovação final** do gate antes de iniciar T1.
> P0 é considerado concluído somente quando backend e UI mínima (P0a + P0b) estiverem
> usáveis pela UI atrás da flag `campaign_enabled`.

## Histórico de revisão
- **v1:** SPEC inicial (pm) — aprovada com ajustes no gate.
- **v2 (esta):** orçamento compartilhado de campanha com reserva atômica; contagem de
  requisições vira métrica soft (sem hard budget); UI mínima obrigatória (P0a+P0b);
  prompts bounty editáveis/versionados no DB; Program vinculado a Company reutilizando
  escopo/ativos; estagnação só sem intenções/workers ativos e sem progresso relevante;
  retomada com novo orçamento/hint; selfupdate/upstream neutralizado no PLAN/deploy.

## Contexto e problema

O ARTEX hoje opera com um único modelo de engajamento por tarefa: o `goals` decompõe o
objetivo em metas e o `planner` encerra a tarefa (`status=done`) quando todas as metas são
provadas via `prove_goal`/`goal_met`. Isso atende CTF/pentest, mas não bug bounty contínuo:
metas cumpridas não devem encerrar a campanha; é preciso orçamento com teto agregado,
parada por estagnação, priorização por valor e política de engajamento. Também não existem
Programa/Campanha/Política, vínculo de tarefas a campanha, prompts por modo editáveis,
dedup/submissões (P2) nem enforcement de egresso (P1).

O P0 entrega a **fundação de campanha** (backend + API + engine + prompts + UI mínima),
mantendo 100% de compatibilidade com tarefas `pentest` e com a API/UI atuais.

## Objetivo

- Modo de engajamento por tarefa: `pentest` (default/atual), `bounty`, `redteam`
  (reservado).
- Programa vinculado a **Company existente** (reutilizando escopo/ativos, sem duplicar
  escopo), Política (RoE) e Campanha com **orçamento compartilhado** e defaults por tarefa.
- Objetivo contínuo em `bounty` com orçamento **hard** de tempo e tokens/custo (reserva
  atômica contra o saldo da campanha + limite por tarefa), estagnação com critérios
  estritos e retomada com novo orçamento/hint.
- Prompts `bounty` default seedados no DB, editáveis/versionados/resetáveis/preview como
  os prompts atuais; seleção por modo.
- UI mínima atrás da flag `campaign_enabled` (default `false`) para operar tudo na prática.
- Deploy incremental direto em produção `/opt/artex` só após aprovação e com
  selfupdate/upstream neutralizados.

## Fora de escopo (P1–P7)

- **P1:** passível de P0 apenas como métrica: contagem real de requisições HTTP no proxy,
  rate limit determinístico, allowlist de hosts/IPs/CIDRs no egresso, DNS
  rebinding/redirect, bloqueio de IPs privados/metadata, gateway de rede, kill switch.
  **P0 não tem quota real de requisições nem controle de segurança de egresso.**
- **P2:** blackboard/memória persistente entre tarefas, fingerprint/dedup de findings,
  ledger de submissões, exportação para `/srv/work/bugbounty/...`.
- **P3:** verificador/triagem independente e ciclo `candidate → verified`.
- **P4:** deep-dive hunter, ingestão de recon, toolchain/imagem de bug bounty.
- **P5:** bundle de evidência, relatórios agregados, pt-BR (UI/prompts/`report.go`),
  renderização/exportação de templates de submissão (P0 só armazena o template).
- **P6:** API token dedicada, MCP server do ARTEX, config-as-code, benchmark/A-B.
- **P7:** camada red team completa (ATT&CK, fases, credenciais/pivôs, OPSEC,
  deconfliction). No P0 `redteam` é apenas enum reservado com comportamento de `pentest`.
- **Exclusões do P0:** não aplicar política automaticamente em `task_scope`/
  `task_constraints`; não duplicar escopo de Company em Programa/Política; não compartilhar
  contadores de requisição como hard budget; não criar UI avançada de relatórios; não
  alterar prompts/overrides `pentest` existentes; não remover volumes nem tocar Tailscale
  `:8443 -> 127.0.0.1:49374`.

## Atores

- **Operador autenticado (JWT existente):** opera tudo pela UI/API — cria Company/Programa/
  Política/Campanha, tarefas, ativa a flag, edita prompts por modo, acompanha uso e
  retoma campanhas.
- **Engine/Planner/Worker:** consomem modo, campanha/política/snapshot, orçamento e
  prompts do modo; em `bounty` operam continuamente respeitando hard budgets e estagnação.
- **Avaliador de campanha:** ticker/checagens pontuais, reserva/settle de tokens/custo,
  parada atômica/idempotente, persistência e recuperação.

## Modelo de domínio

### Relações principais
```
Company (existente: company_scope + assets)
  └─ Program (N programas por company; escopo herdado/derivado, não duplicado)
       ├─ Policy (N políticas; exclusões/RoE, sem allowlist positiva própria)
       └─ Campaign (N campanhas por program; policy do mesmo program)
            ├─ budget compartilhado da campanha (hard cap agregado)
            ├─ campaign_budget_state (reserva/consumo atômicos)
            └─ Task (N tarefas; tasks.campaign_id; bounty exige campanha)
                 ├─ task_campaign_state (snapshot + overrides + estado)
                 ├─ task_campaign_stops (histórico de paradas/retomadas)
                 └─ llm_budget_reservations (reservas/settles de chamadas LLM)
```
- **Escopo:** o escopo positivo do Programa é o da Company (`company_scope` + ativos
  vinculados); Program/Policy não têm lista positiva duplicada. Policy possui apenas
  `exclusions` adicionais e regras RoE.
- **Programa:** `id`, `company_id` **obrigatório** (FK `companies.id`), `name`,
  `description`, `status` (`active|archived`, default `active`), timestamps.
  - Company inexistente → 400; exclusão de Company com Programa vinculado → 409;
    Programa arquivado é somente leitura (exceto reativação de `status`) e não aceita
    novas políticas/campanhas/vínculos; exclusão de Programa com políticas/campanhas/
    tarefas vinculadas → 409.
- **Política:** `id`, `program_id`, `name`, `exclusions`, `rate_limits`, `window`,
  `allowed_methods`, `test_accounts`, `severity_rubric`, `known_issues`,
  `submission_template`; sem `scope` positivo e sem segredos.
  - `exclusions`: itens `{type, value, note?, reason?}`, tipos
    `root_domain|subdomain|wildcard|url|ip|cidr|other`; validação sintática.
  - `rate_limits`: `{target: global|host|path_prefix, target_value?, requests_per_second?,
    requests_per_minute?, max_concurrent?, note?}`; armazenado/exibido como orientação;
    **não aplicado no P0** (P1).
  - `window`: `{timezone IANA (default UTC), start_at?, end_at?, days_of_week?,
    daily_start?, daily_end?}` (RFC3339/`HH:MM`); sem enforcement no P0.
  - `allowed_methods`: `null` (não especificado) ou subconjunto de
    `GET,HEAD,OPTIONS,POST,PUT,PATCH,DELETE`; `[]` = nenhum; sem enforcement no P0.
  - `test_accounts`: somente `{label, identifier, role?, notes?}` — **chaves
    desconhecidas/segredos (password, token, cookie, secret, api_key, credential) → 400**;
    nada de segredo é persistido/retornado.
  - `severity_rubric`: `{critical?, high?, medium?, low?, notes?}` (textos limitados).
  - `known_issues`: `{title, description?, disposition: out_of_scope|duplicate|
    accepted_risk|informational|other, reference?}`.
  - `submission_template`: `{title_example?, body_markdown, fields?: [{name, label?,
    required?, instructions?}]}`; P0 armazena/exibe, não renderiza/exporta.
- **Campanha:** `id`, `program_id`, `policy_id` (do mesmo programa), `name`,
  `description`, `status` (`active|archived`), `budget` (pool compartilhado hard),
  `default_task_budget` (caps default por tarefa), `default_stagnation`, timestamps.
  - `budget`: `{time_seconds, max_tokens, max_cost_usd, pricing:{input_usd_per_million,
    output_usd_per_million, cache_read_usd_per_million, cache_write_usd_per_million}}`.
    Exige **ao menos um hard cap agregado > 0** (`time_seconds > 0 || max_tokens > 0 ||
    max_cost_usd > 0`); se `max_cost_usd > 0`, exige ao menos uma taxa de pricing > 0.
  - `default_task_budget`: `{time_seconds?, max_tokens?, max_cost_usd?}` (0/ausente = sem
    cap específico da tarefa; o pool da campanha sempre limita). Sem `pricing` próprio:
    custo é apurado sempre com o `pricing` da campanha.
  - `default_stagnation`: `{enabled, window_seconds}` (`enabled` exige `window_seconds>0`).
  - Alterações de `budget` são **live** para tarefas existentes (top-up/ajuste), não
    retroativas para policy/snapshot; não é permitido reduzir abaixo de
    `consumido + reservado` (409/400). Alterações de `default_task_budget`/
    `default_stagnation` só afetam novas tarefas.
  - Campanha arquivada: somente leitura (exceto reativação de `status`), bloqueia novos
    vínculos/tarefas; tarefas já vinculadas continuam com snapshot/pool até parar.
- **Tarefa:** `engagement_mode` (`pentest` default, `bounty`, `redteam`), `campaign_id`.
  - `bounty` exige `campaign_id` de campanha/programa ativos; `pentest`/`redteam` aceitam
    `campaign_id` opcional como metadado, sem orçamento/estado de campanha.
  - `engagement_mode` é editável apenas antes de `first_run_at` e de estado terminal
    (mesma regra de vínculo tardio: `pentest`↔`bounty`↔`redteam`, criando/removendo
    snapshot/estado conforme o modo); após o início é imutável. Ausente/legado =
    `pentest`.
  - Em `redteam` (P0), comportamento/prompts idênticos a `pentest`; a UI não pode oferecer
    `redteam` como opção funcional (oculto ou desabilitado como "Experimental/em breve").
- **Orçamento compartilhado × por tarefa (bounty):**
  - `effective_task_budget` = merge `campaign.default_task_budget` + override da tarefa
    (parcial; `0` explícito = sem cap naquela dimensão; pool da campanha continua
    valendo). Snapshot na criação; pode ser incrementado na retomada.
  - **Tempo:** campanha tem `clock_started_at` no primeiro início de tarefa `bounty`
    vinculada; o hard cap agregado é `clock_started_at + budget.time_seconds` (tempo de
    calendário compartilhado, tasks concorrentes consomem o mesmo relógio). Cada tarefa
    também tem `first_run_at + effective_task_budget.time_seconds`. O que vencer primeiro
    para a tarefa/campanha.
  - **Tokens/custo (hard, compartilhado):** antes de cada chamada LLM de tarefa `bounty`,
    reserva atômica transacional contra o saldo da campanha (`budget - consumido -
    reservado`) e contra o cap da tarefa; a reserva usa limite superior conservador
    (bytes de entrada + `max_tokens` de saída). Após a chamada, settle com o uso real
    (libera sobra, soma consumo); em erro, libera a reserva. Reservas órfãs (crash) são
    expiradas/liberadas na recuperação. `llm_usage` continua sendo o ledger analítico;
    os contadores de orçamento (reservado/consumido) são a fonte do hard cap.
  - Tarefa nunca pode exceder o saldo da campanha; quando o pool da campanha zera,
    **todas** as tarefas `bounty` ativas vinculadas são paradas com motivo
    `campaign_budget_*`; se o limite da tarefa zera, só ela para (`budget_*`).
  - **Requisições:** **não é hard budget no P0 e não controla segurança**. Pode ser
    exibida apenas uma métrica aproximada (`observed_requests_approx`, baseada em
    chamadas de ferramenta com potencial de egresso quando disponíveis), rotulada como
    aproximada ("1 Bash pode gerar N requisições HTTP"); não gera `stop_reason`, não
    bloqueia execução e não é condição de parada. Medição real de HTTP fica no P1.
- **Estagnação (`bounty`):**
  - `{enabled, window_seconds}` efetivo (campanha + override da tarefa).
  - Eventos de progresso relevante: novo finding, novo fact, novo ativo/endpoint/serviço
    ou incremento de cobertura atribuído/ligado à tarefa, meta marcada `met`.
  - Só para quando `enabled`, `now - last_progress_at >= window_seconds`,
    **não há intenção `open` nem `running`**, **não há worker/execução LLM ativa** da
    tarefa, e a tarefa não está pausada. **Nunca para durante worker ativo.**
  - Pausa suspende as checagens de parada, mas não congela relógios de tempo/orçamento
    (consistente com `timeout_seconds`).
  - Estado (`last_progress_at`, `stop_reason`, `stopped_at`) persistido em
    `task_campaign_state`; histórico append-only em `task_campaign_stops`.
- **Stop reasons** (`task_campaign_state.stop_reason` / histórico):
  - Tarefa: `budget_time_exhausted`, `budget_tokens_exhausted`, `budget_cost_exhausted`,
    `stagnated`.
  - Campanha (propagado para as tarefas paradas): `campaign_budget_time_exhausted`,
    `campaign_budget_tokens_exhausted`, `campaign_budget_cost_exhausted`.
  - `timeout_seconds` legado continua levando a `status=timeout`; em empate entre timeout
    legado e orçamento de tempo, vence `timeout`; o que disparar primeiro vence.
- **Retomada (`bounty`):** endpoint/UI para tarefa `done` parada por orçamento ou
  estagnação: aceita `additional_task_budget`, `additional_campaign_budget`, `hint` e/ou
  `reset_stagnation`; registra histórico, aplica incrementos atomicamente (respeitando
  política de redução), adiciona hint ao grafo da tarefa, limpa `stop_reason`/`stopped_at`
  ativos, usa `last_progress_at=now` quando resetado, revalida campanha/programa ativos e
  volta a tarefa para `running` (wake do engine). Sem incremento suficiente no eixo
  esgotado (ou sem hint/reset para estagnação) → 400.
- **Prompts por modo:** variantes `bounty` para `goals`, `planner` e `worker` são
  **defaults seedados no DB** (`agent_prompts` com modo), editáveis pela UI/API, com
  histórico de versões, reset para o default do modo e preview com variáveis — igual aos
  prompts atuais. `pentest` e overrides existentes intocados; `redteam` resolve para
  `pentest`. Apenas tails code-owned (diretiva de idioma, artefatos, tráfego, escopo de
  goals, constraints) permanecem fixos e sempre anexados.
- **Contexto de campanha nos prompts (`bounty` apenas):** bloco do planner no input da
  rodada e resumo de política no system do worker, com ordem de prioridade/truncamento
  determinística (detalhada no PLAN): status de orçamento/estagnação primeiro; depois
  escopo derivado da Company + exclusões, métodos/janela, known issues, rate limits,
  rubrica, contas de teste (sem segredos); template de submissão fora do contexto de
  execução. Toda omissão/truncamento tem marcador explícito; nunca inclui segredos.

## Fluxos principais

1. **Ativar recurso:** operador liga `campaign_enabled` em System → Settings (ou
   `PUT /api/settings`). Desligada (default): rotas novas 404, UI de campanha oculta/
   desabilitada, `POST /api/tasks` rejeita modo não-`pentest`/campos de campanha.
2. **Preparar campanha na UI:** criar/editar Company existente (fluxo atual) → Program
   vinculado à Company → Policy (exclusões/RoE) → Campaign (budget pool, default task
   budget, estagnação, policy).
3. **Criar tarefa:** no drawer de criação de tarefas, escolher modo (Pentest default;
   Bug Bounty exige campanha; Red Team desabilitado/experimental), campanha, caps de
   orçamento da tarefa e estagnação; validações no servidor.
4. **Execução bounty:** planner/worker usam prompts do modo e contexto; metas provadas
   são marcos; orçamento compartilhado reservado/settled; UI de tarefa mostra uso por
   tarefa e saldo da campanha, estado, stop reason e histórico.
5. **Estagnação/limite:** parada controlada atômica/idempotente, sem deixar intenção
   `running`; tarefa vai a `done` com motivo e histórico.
6. **Retomada:** operador clica Retomar na tarefa (ou chama API), informa orçamento
   adicional e/ou hint; tarefa volta a `running` e o saldo é atualizado.
7. **Prompts:** em System → Agents, abas por modo (Pentest/Bug Bounty para
   goals/planner/worker): editar, salvar nova versão, ver histórico, resetar default,
   preview. Fluxo atual de `pentest` inalterado.
8. **Deploy:** ao fim dos blocos validados, deploy incremental em `/opt/artex` com
   selfupdate neutralizado, fork no origin/compose, tag `sha-<12>`, backup, smoke e
   rollback documentado (ver `docs/ops/deploy-pipeline.md`).

## Requisitos funcionais

- **RF-01 Modo de engajamento:** `engagement_mode` (`pentest` default, `bounty`,
  `redteam`), editável somente antes de `first_run_at` (via edição pré-início) e imutável
  depois; exposto em DTO/lista/filtro; legado lido como `pentest`. `redteam` não é
  ofertado como opção funcional na UI (oculto ou desabilitado "Experimental/em breve");
  API aceita `redteam` com comportamento `pentest`.
- **RF-02 Feature flag:** `GET/PUT /api/settings` inclui `campaign_enabled` (default
  `false`, fail-closed); flag desligada → rotas novas e `campaign-state`/resume 404,
  `POST /api/tasks` rejeita campos não-`pentest` (400), UI de campanha oculta/desabilitada,
  tarefas `bounty` já criadas continuam operando com engine/avaliador.
- **RF-03 Programas vinculados a Company:** CRUD autenticado com `company_id`
  obrigatório; escopo derivado da Company (`company_scope`/ativos), sem duplicação;
  exclusão/arquivamento com regras 409; Company com Programa não pode ser excluída (409).
- **RF-04 Política:** CRUD por Programa com validação estrita dos campos; sem `scope`
  positivo; sem segredos em `test_accounts` (chaves desconhecidas → 400); sem aplicação
  automática de escopo/constraints no P0.
- **RF-05 Campanha:** CRUD com `program_id`, `policy_id` do mesmo programa, `budget`
  compartilhado com ≥1 hard cap, `default_task_budget`, `default_stagnation`; filtros,
  paginação, limites de corpo; exclusão 409 com tarefa viva; arquivamento somente leitura.
- **RF-06 Snapshots e live budget:** policy/task defaults congelados em snapshot por
  tarefa; `budget` da campanha é live com proteção contra redução abaixo de
  consumido+reservado; alterações de policy/defaults só afetam novas tarefas.
- **RF-07 Criação de tarefa:** `POST /api/tasks` estendido com `engagement_mode`,
  `campaign_id`, `campaign_task_budget` (caps da tarefa) e `campaign_stagnation`
  (override); valida flag/campanha/programa/policy/company, hard cap da campanha e
  overrides; grava snapshot/estado para `bounty`; `pentest`/`redteam` sem orçamento.
- **RF-08 Edição pré-início:** `PUT /api/tasks/{id}/campaign` (com `campaign_id` e,
  opcionalmente, `engagement_mode`, `campaign_task_budget`, `campaign_stagnation`) edita
  modo/campanha/orçamento/estagnação antes de `first_run_at`; depois/terminal 409;
  `bounty` não fica sem campanha; revalida e cria/atualiza snapshot/estado; `pentest`/
  `redteam` remove estado de campanha e persiste só o vínculo (se houver).
- **RF-09 Leitura/estado/uso:** DTO de tarefa com `engagement_mode` e `campaign_id`;
  filtro `?campaign_id=`; `GET /api/tasks/{id}/campaign-state` com snapshot, orçamento
  efetivo, uso da tarefa, saldo/uso da campanha, estagnação, `stop_reason`, `stopped_at` e
  histórico; `GET /api/campaigns/{id}/usage` com pool, reservado, consumido, restante e
  uso por tarefa; para `pentest`/`redteam`: `applicable=false`.
- **RF-10 Objetivo contínuo:** em `bounty`, provar metas (inclusive todas) não encerra;
  ramo goalless não encerra; `goal_met` não ofertado/recusado; `prove_goal` não marca
  `GoalMet`; término só por orçamento/estagnação/timeout legado/controle manual.
- **RF-11 Hard budget tempo/tokens/custo:** tempo compartilhado da campanha + tempo por
  tarefa; tokens/custo com reserva atômica contra saldo da campanha e cap da tarefa,
  settle/liberação, recuperação de reservas órfãs; parada de tarefa ou de todas as tarefas
  da campanha conforme o eixo; propagação de motivo; logs/observabilidade sem segredos.
- **RF-12 Métrica soft de requisições:** exibir apenas indicador aproximado de chamadas
  de ferramentas de egresso (quando disponível), explicitamente rotulado como aproximado;
  não é hard budget, não gera stop, não bloqueia e não é controle de segurança.
- **RF-13 Estagnação:** progresso por finding/fact/ativo-ou-cobertura/meta `met`; parada
  apenas sem intenções open/running e sem worker/LLM ativo; nunca durante worker ativo;
  pausa suspende checagem sem congelar relógios; persistência e detecção ≤ 30 s.
- **RF-14 Precedência, idempotência e ciclo de vida:** primeira condição vencedora
  persiste em CAS; timeout legado vence empate; parada idempotente; recuperação no
  restart sem reviver tarefa terminal nem resetar uso/relógios; intenções `running`
  encerradas; exclusão/arquivamento preservam garantias.
- **RF-15 Retomada:** endpoint/UI de resume com orçamento adicional (tarefa e/ou
  campanha), hint e reset de estagnação; validações; histórico append-only; reativa
  tarefa `done` e acorda engine; sem estado inconsistente em concorrência.
- **RF-16 Prompts editáveis/versionados por modo:** defaults `bounty` seedados no DB para
  `goals`/`planner`/`worker`; `pentest` existente intacto; `redteam` usa `pentest`; API/UI
  de edição com `engagement_mode` (default `pentest` retrocompatível), histórico por
  modo, reset ao default do modo, preview; resolver por `(agente, modo)` com fallback
  para o prompt `pentest` se a variante `bounty` estiver ausente; tails code-owned
  (idioma/artefatos/tráfego/constraints) sempre anexados.
- **RF-17 Contexto de campanha:** somente em `bounty`; planner recebe bloco situacional
  no input; worker recebe resumo de política no system; ordem de prioridade e
  truncamento determinísticos com marcadores explícitos; sem segredos; respeita
  snapshot; `pentest`/`redteam` não recebem o bloco.
- **RF-18 Priorização por valor:** prompt `bounty` do planner instrui `priority` 0–10
  por valor/rubrica/known issues; ordenação existente `priority DESC, id ASC` mantida.
- **RF-19 Migration/compatibilidade/relações:** DDL aditiva/idempotente; nenhum backfill
  destrutivo em tarefas/prompts/settings; prompts existentes viram `pentest`; Company
  reutilizada; archive/restore cobre novas tabelas/estado; restauração `bounty` exige
  campanha/programa/estado existentes (erro claro se removidos).
- **RF-20 UI mínima (P0b) atrás da flag:** toggle em Settings; página de Campanhas com
  CRUD de Programas (seletor de Company), Políticas e Campanhas (budget/defaults/
  estagnação); drawer de tarefa com modo (Red Team desabilitado/experimental), campanha,
  caps de orçamento e estagnação na criação e na edição pré-início; lista/detalhe com
  modo, campanha, uso/saldo, stop
  reason e Retomar; editor de prompts com abas por modo, histórico/reset/preview.
  Textos novos presentes nos 5 locales existentes (`en/ko/zh/es/ja`), sem pt-BR no P0.
  P0 só é aceito com UI usável e smoke manual.

## Requisitos não funcionais
- **RNF-01 Desempenho:** consultas de reserva/estado por índices (`campaign_id`,
  `task_id`, parciais de bounty ativa); ticker de 5 s só examina tarefas `bounty` ativas;
  sem overhead em `pentest`.
- **RNF-02 Concorrência/integridade:** reserva/settle/liberação e parada em transações
  com locks (`campaign_budget_state`, `task_campaign_state`) e CAS; sem deadlock; sem
  intenção `running` após parada; testes `-race`.
- **RNF-03 Persistência/restart:** uso, reservas, relógios, estagnação, histórico e stop
  reason persistidos; recuperação no boot.
- **RNF-04 Segurança/privacidade:** JWT atual; limites de corpo (256 KiB nas rotas novas;
  tasks 1 MiB); whitelist estrita sem segredos; logs sem segredos/conteúdo sensível;
  flag fail-closed.
- **RNF-05 Compatibilidade:** Go+PostgreSQL+Next.js atuais; Linux/amd64; sem serviços
  externos novos; tasks `pentest` e API/UI atuais sem regressão; rollback binário
  compatível com schema aditivo.
- **RNF-06 UI/UX:** componentes existentes, acessibilidade e padrões atuais; estados de
  erro/loading claros; textos i18n nos 5 locales; nenhuma opção funcional de redteam.
- **RNF-07 Observabilidade:** logs de parada/reserva/retomada com `task_id`,
  `campaign_id`, modo e motivo (sem segredos/política); `campaign-state`/history
  consultáveis.
- **RNF-08 Qualidade:** Go build/vet/test sem DB e com DB (6 pacotes), web tests, i18n,
  build estático, biome e guarda CJK verdes; `go build -tags embedui` validado no bloco
  de entrega.

## Critérios de aceite (testáveis)

- [ ] **CA-01 (RF-19):** schema 2× em banco legado sem erro; tarefas legadas leem
  `pentest`/`campaign_id NULL`; prompts/settings/tasks existentes inalterados; prompts
  existentes viram modo `pentest` sem mudar conteúdo nem `current_prompt_id`.
- [ ] **CA-02 (RF-02/20):** flag default `false`; `GET /api/settings` expõe `false`;
  rotas novas/campaign-state/resume 404; UI de campanha não funcional/oculta; criação
  `pentest` normal com DTO incluindo `engagement_mode=pentest`; `bounty`/`campaign_id` →
  400; toggle em Settings ativa as APIs/UI; desligar bloqueia novas operações mas tarefa
  `bounty` existente continua.
- [ ] **CA-03 (RF-03):** Programa exige `company_id` existente; escopo do Programa é
  derivado de `company_scope`/ativos da Company (sem cópia/duplicação); Company com
  Programa não pode ser excluída (409); Programa arquivado bloqueia novas políticas/
  campanhas/vínculos; exclusão de Programa com dependências 409.
- [ ] **CA-04 (RF-04):** CRUD Policy com round-trip completo; sem campo `scope` positivo;
  validações rejeitam timezone/HH:MM/RFC3339/enums/negativos inválidos; `test_accounts`
  com password/token/cookie/secret/api_key/credential → 400 e nada é persistido/retornado;
  exclusão referenciada por campanha → 409.
- [ ] **CA-05 (RF-05/06):** CRUD Campaign com budget/default_task_budget/
  default_stagnation; campanha sem hard cap agregado → 400; `max_cost_usd>0` sem pricing
  >0 → 400; policy de outro programa → 400; redução de budget abaixo de
  consumido+reservado → 409/400; arquivada somente leitura; exclusão com tarefa viva 409.
- [ ] **CA-06 (RF-06):** alterar policy/default_task_budget/default_stagnation não altera
  snapshot/estado de tarefa existente; alterar budget live reflete no saldo das tarefas
  existentes; nova tarefa usa novos defaults; programa/campanha arquivados bloqueiam
  novas criações/vínculos.
- [ ] **CA-07 (RF-07):** criação `bounty` exige `campaign_id` ativo de programa ativo;
  overrides parciais mergem sobre `default_task_budget`; `0` explícito remove cap da
  tarefa naquela dimensão mas o pool da campanha continua limitando; `pentest`/`redteam`
  com `campaign_id` válido persistem vínculo sem snapshot; budgets de campanha/tarefa
  inválidos → 400.
- [ ] **CA-08 (RF-08/09):** `PUT /api/tasks/{id}/campaign` edita modo/campanha/caps de
  tarefa/estagnação antes de `first_run_at` (criando/removendo snapshot/estado) e retorna
  409 depois/terminal; `bounty` + null → 400; filtro `?campaign_id=`; `campaign-state` de
  `bounty` mostra snapshot, orçamento efetivo, uso da tarefa, saldo/uso da campanha,
  estagnação, stop reason/stopped_at/histórico; `pentest`/`redteam` retornam
  `applicable=false`; `GET /api/campaigns/{id}/usage` mostra agregado e por tarefa.
- [ ] **CA-09 (RF-10/14):** em `bounty`, provar metas (inclusive todas) mantém `running`,
  não cancela workers e permite novas rodadas; sem metas abertas não auto-encerra;
  `goal_met` ausente/recusado; regressão `pentest` continua indo para `done` ao provar
  todas as metas e `timeout_seconds` continua `timeout`.
- [ ] **CA-10 (RF-11):** hard cap de tempo da campanha para todas as tarefas ativas no
  deadline compartilhado (motivo `campaign_budget_time_exhausted`) e cap por tarefa para
  só ela (`budget_time_exhausted`); `campaign-state`/usage refletem consumo e congelam
  após parada.
- [ ] **CA-11 (RF-11):** tokens/custo: chamada LLM de tarefa `bounty` reserva
  atomicamente contra o pool e o cap da tarefa; settle ajusta consumo/libera sobra; em
  erro libera reserva; reserva órfã é liberada após recuperação; duas tarefas concorrentes
  nunca reservam além do saldo da campanha; esgotar pool para todas as tarefas ativas
  com motivo `campaign_budget_*`; esgotar cap da tarefa para só ela; custo usa `pricing`
  da campanha e fórmula correta; redução de budget abaixo de consumido+reservado rejeitada.
- [ ] **CA-12 (RF-12):** não existe hard budget de requisições nem `stop_reason` de
  requisições; a UI/estado só exibe métrica aproximada rotulada como tal (ou nada quando
  indisponível) e ela não bloqueia/para tarefas; teste garante que N chamadas Bash não
  causam parada por requisições.
- [ ] **CA-13 (RF-13):** estagnação só para com `enabled`, janela vencida, **zero**
  intenções open/running e **zero** worker/LLM ativo; se houver worker ativo ou intenção
  aberta, não para mesmo com janela vencida; progresso por finding, fact, ativo/cobertura
  ou meta `met` atualiza `last_progress_at` transacionalmente e adia; pausa suspende
  checagem sem congelar relógios; motivo `stagnated` persiste e detecção ≤ 30 s.
- [ ] **CA-14 (RF-14):** precedência/idempotência: timeout legado vence empate e leva a
  `status=timeout`; orçamento anterior leva a `done` com motivo; reavaliações concorrentes
  não alteram o primeiro motivo; nenhuma intenção fica `running`; restart recupera
  reservas/uso/relógios/estado e não revive `done`; pausa/retomada corretas.
- [ ] **CA-15 (RF-15):** resume de `bounty` parada por orçamento exige incremento
  suficiente no eixo esgotado (tarefa ou campanha) e volta a `running` aplicando o
  incremento atomicamente; resume de `stagnated` exige hint ou reset; histórico
  append-only registra paradas/retomadas; campanha/programa inativos bloqueiam; UI
  oferece Retomar com campos de orçamento/hint.
- [ ] **CA-16 (RF-16):** defaults `bounty` de goals/planner/worker seedados no DB apenas
  se ausentes; `pentest` renderizado idêntico ao baseline (inclusive overrides); `redteam`
  igual a `pentest`; `bounty` usa prompt do DB do modo; editar salva nova versão; histórico
  por modo; reset restaura default `bounty` (sem tocar `pentest`); preview funciona; apagar
  variante `bounty` cai no fallback `pentest` + tails code-owned; `langDirective` sempre
  presente em todos os modos.
- [ ] **CA-17 (RF-17):** bloco do planner e resumo do worker aparecem só em `bounty`;
  ordem de prioridade e truncamento determinísticos (mesma entrada → mesma saída, ≤
  limites, UTF-8 válido, marcadores explícitos de omissão/truncamento); escopo derivado
  da Company + exclusões; sem segredos; template de submissão fora do contexto de
  execução; `pentest`/`redteam` não recebem bloco.
- [ ] **CA-18 (RF-18):** prompt `bounty` do planner instrui `priority` 0–10; intenção
  prioridade 9 é reivindicada antes da 3 pela ordenação existente, sem novo motor de
  score.
- [ ] **CA-19 (RF-19):** archive/restore: `pentest` legada restaura como `pentest`/sem
  campanha; `bounty` preserva modo, campanha, estado, histórico e overrides enquanto
  campanha/programa/company existirem; se campanha/programa/company foi removida, restore
  falha com erro claro em `restore_failed` sem virar `pentest`; snapshot antigo sem novas
  tabelas restaura como `pentest`; stub compactado zera campos/estado.
- [ ] **CA-20 (RF-20):** UI: toggle em Settings liga/desliga; página de Campanhas com CRUD
  de Programas (Company picker), Políticas e Campanhas; drawer de tarefa com seletor de
  modo (Red Team desabilitado/experimental), campanha, budget e estagnação na criação e na
  edição pré-início; tarefa lista/detalhe mostra modo/campanha/uso/saldo/stop reason e
  botão Retomar; editor de prompts com abas de modo/histórico/reset/preview; com flag off
  UI não oferece operações de campanha; textos nos 5 locales e checks web/i18n/CJK verdes.
- [ ] **CA-21 (RNF-07/08):** logs de parada/reserva/retomada contêm IDs/modo/motivo sem
  segredos/política; suítes Go (sem DB e 6 pacotes com PostgreSQL), frontend, build
  estático, biome e guarda CJK verdes; `go build -tags embedui` embute o web buildado.
- [ ] **CA-22 (RF-11/RNF-02):** teste de concorrência (`-race`) com múltiplas reservas
  simultâneas na mesma campanha/tarefa não excede saldo nem cap, não gera contador
  negativo e não deixa reservas presas após settles/erros.

## Compatibilidade, migração e relações
- **DDL:** novas tabelas `programs`, `policies`, `campaigns`, `campaign_budget_state`,
  `llm_budget_reservations`, `task_campaign_state`, `task_campaign_stops`,
  `agent_prompt_current`; colunas `tasks.engagement_mode` (default `'pentest'`),
  `tasks.campaign_id`, `agent_prompts.engagement_mode` (default `'pentest'`); índices
  aditivos. Tudo `IF NOT EXISTS`/`ADD COLUMN IF NOT EXISTS`, executável N vezes.
- **Prompts:** atualizar unicidade para `(agent_id, engagement_mode, version)` sem perder
  linhas/versões; `agents.current_prompt_id` continua o ponteiro de `pentest` (compat),
  `agent_prompt_current` cobre modos; seeds `bounty` só inserem se ausentes; reset/seed
  não sobrescrevem overrides existentes.
- **Dados existentes:** tarefas legadas = `pentest`; Companies existentes intocadas;
  Programs novos exigem Company existente; zero UPDATE destrutivo/backfill em conteúdo.
- **Archive/restore:** incluir `task_campaign_state`, `task_campaign_stops` e validação
  de `campaign_budget_state`/campanha/programa/company; formato v3 aditivo (chaves extras
  ignoradas por binário antigo); stub compactado limpa modo/campanha/estado; restauração
  legada = `pentest`; falhas claras quando dependências removidas.
- **Rollback binário:** schema aditivo + flag default false; binário anterior ignora
  colunas/tabelas extras; tarefas `bounty` ativas devem ser pausadas antes de rollback
  para binário sem avaliador (documentado no SUMMARY/deploy).

## Premissas/decisões assumidas (para aprovação final)
- **P-01:** `redteam` é enum reservado no P0, comportamento `pentest`, não funcional na UI.
- **P-02:** `bounty` exige campanha; campanha exige ≥1 hard cap agregado (tempo/tokens/
  custo); política é snapshot por tarefa; budget da campanha é live.
- **P-03:** hard budgets P0 = tempo e tokens/custo; requisições = métrica aproximada soft,
  sem quota/controle; P1 traz medição real de HTTP e rate limits.
- **P-04:** tokens/custo usam reserva atômica com limite superior conservador e settle
  pelo uso real; `llm_usage` permanece analítico; contadores de orçamento são a fonte do
  hard cap; `pricing` é sempre da campanha.
- **P-05:** tempo da campanha é relógio de calendário compartilhado desde o primeiro
  início de tarefa `bounty`; tempo da tarefa é por `first_run_at`; pausa não congela
  relógios.
- **P-06:** estagnação exige zero intenções open/running e zero worker/LLM ativo e
  progresso = finding/fact/ativo-ou-cobertura/meta `met`; retomada via orçamento adicional
  e/ou hint/reset.
- **P-07:** Programa vinculado a Company existente; escopo positivo derivado de
  `company_scope`/ativos; Policy só exclusões + RoE; sem duplicação.
- **P-08:** UI mínima faz parte do P0 (P0a backend + P0b UI); prompts bounty editáveis/
  versionados no DB; P0 concluído somente com UI usável e deploy validado em produção.
- **P-09:** selfupdate/upstream neutralizados antes do primeiro deploy; origin/compose de
  produção passam ao fork com tag imutável; rollback documentado.
