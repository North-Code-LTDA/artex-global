# Proposta — pipeline de build/deploy do fork para `/opt/artex`

Status: **proposta revisada pós-gate** (aguardando aprovação final; nenhuma alteração
de produção ou CI foi feita ainda).
Data: 2026-12-24 (v2 — inclui neutralização do selfupdate/upstream e origin/compose do fork).

## 1. Situação atual (verificada em leitura)

- Produção em `/opt/artex` (clone Git no commit `06b36d7`). **Atenção:** o remoto
  `origin` do clone de produção aponta para `jiwoochris/artex-global` (upstream).
- Docker Compose do projeto `artex`:
  - `artex-artex-1`: imagem `ghcr.io/jiwoochris/artex-global:v0.3.15-global.1` (imagem do
    upstream), portas `127.0.0.1:8787` (UI/API) e `127.0.0.1:8788` (proxy); bind mounts
    `/opt/artex/data -> /app/data` e `/opt/artex/skills -> /app/skills`.
  - `artex-postgres-1`: `postgres:16-alpine`, volume nomeado `artex_pgdata`.
- `/api/health` OK, versão `0.3.15-global.1`; `/opt/artex/data` ~136 KB.
- `docker-compose.yml` da produção referencia `ghcr.io/jiwoochris/artex-global:${ARTEX_TAG:-latest}`
  e `.env` contém `ARTEX_TAG` (valor não exposto nos relatórios).
- `selfupdate/github.go` define `const Repo = "jiwoochris/artex-global"` e consulta
  releases do upstream; o botão de atualização da UI / `start.sh` pode baixar e executar
  binário do upstream em um fork.
- Tailscale `:8443 -> 127.0.0.1:49374` pertence a outro serviço e não será tocado.

## 2. Objetivo do pipeline

- Publicar imagens **do fork** (`North-Code-LTDA/artex-global`) com **tag imutável por
  commit** (`sha-<12 hex>`), com rollback determinístico; nunca usar `latest` do upstream
  em produção.
- Manter `ghcr.io/north-code-ltda/artex-global` como registro primário e oferecer build
  local na VPS como fallback (sem depender de GHCR).
- Atualizar `/opt/artex` de forma incremental: apenas o serviço `artex` é recriado;
  `postgres`, `artex_pgdata`, `data/` e `skills/` são preservados; backup e rollback
  obrigatórios.
- **Neutralizar o selfupdate antes do primeiro deploy do fork.**

## 3. Neutralização do selfupdate/upstream (obrigatório antes do 1º deploy)

Duas camadas (defense in depth):

1. **Desabilitar o selfupdate no fork (P0/T13):** adicionar flag de build/ambiente
   `ARTEX_SELFUPDATE_DISABLED=1` (default `false` no código atual, forçado `true` no build
   de produção do fork) que faz `selfupdate` e as rotas de update/stream/apply da UI
   responderem "atualização automática desabilitada neste fork" sem consultar GitHub nem
   substituir binário. O `start.sh` não deve relançar/instalar update nesse modo.
2. **Redirecionar a fonte (defense in depth):** alterar `selfupdate.Repo` para
   `North-Code-LTDA/artex-global` e validar URLs de release apenas desse repositório;
   enquanto o fork não publicar Releases zipadas com `SHA256SUMS`, a UI fica sem update
   automático (estado explícito), nunca buscando o upstream.

Pré-requisitos no primeiro deploy do fork:
- `git -C /opt/artex remote set-url origin https://github.com/North-Code-LTDA/artex-global.git`
  (e registrar o remoto upstream se necessário para consulta, sem usá-lo para deploy).
- Atualizar o compose de produção (ou `docker-compose.override.yml`) para
  `image: ghcr.io/north-code-ltda/artex-global:${ARTEX_TAG}` com `ARTEX_TAG=sha-<12>`
  imutável; nunca `latest`.
- Adicionar `ARTEX_SELFUPDATE_DISABLED=1` ao `.env` de produção (sem imprimir segredos).
- A primeira imagem do fork já deve conter a neutralização no binário.

## 4. Mudanças propostas no repositório do fork (quando aprovado)

1. **Workflow de imagem do fork** (`.github/workflows/fork-image.yml`):
   - gatilhos: `workflow_dispatch` e push em `main`;
   - etapas: `npm ci` + `npm run build:static` em `web/`; cópia de `web/out/.` para
     `server/webui/dist/`; build:
     `CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -tags embedui -ldflags "-s -w -X main.version=sha-<12>" -o dist/amd64/artex ./cmd/artex`
     (inclui a neutralização do selfupdate);
   - build/push com `docker/build-push-action` para
     `ghcr.io/north-code-ltda/artex-global:sha-<12>` (tag imutável), permissões
     `contents: read`, `packages: write`; `GITHUB_TOKEN` nativo.
   - Para `docker pull` na VPS sem credencial, o pacote GHCR do fork deve ser público;
     alternativa: `docker login ghcr.io` com token de leitura (nunca versionado).
2. **Build local de fallback** (`scripts/deploy-prod.sh` ou `Dockerfile.build`
   multi-stage): reproduz os passos dentro de `node:22` e `golang:1.26` e marca a imagem
   localmente como `ghcr.io/north-code-ltda/artex-global:sha-<12>` (mesma tag imutável),
   sem depender do GHCR.
3. **Compose do fork:** `docker-compose.yml` referencia
   `ghcr.io/north-code-ltda/artex-global:${ARTEX_TAG}` (tag `sha-<12>`), mantendo
   `postgres:16-alpine` e o volume `pgdata`. Em produção, aplicar por override ou pelo
   clone do fork.
4. **Selfupdate:** conforme seção 3 (flag de desabilitação + `Repo` do fork).
5. **Script de deploy/rollback** (`scripts/deploy-prod.sh`, na VPS a partir de commit
   validado):
   - valida árvore limpa/commit esperado, tag `sha-<12>` e imagem presente;
   - backup em `/opt/artex/backups/<timestamp>/` com `umask 077`:
     `pg_dump -Fc` via `docker exec` usando variáveis do próprio contêiner (sem imprimir
     segredos), tar de `/opt/artex/data` e `/opt/artex/skills`, cópia de `.env`/compose/
     override, registro da imagem/tag anterior e `SHA256SUMS`;
   - atualiza `ARTEX_TAG=sha-<12>` (nunca `latest`);
   - `docker compose up -d --no-deps artex` (não recria `postgres`);
   - smoke: `/api/health` com versão esperada, logs de migração sem erro, contagens
     preservadas;
   - em falha: restaura a tag anterior (`$BK/previous-image.txt`) e
     `docker compose up -d --no-deps artex`; dump/backup completo só em último caso e
     com aprovação explícita.
6. **Gate de implantação:** commit na branch, testes/QA/reviewer verdes, push no fork e
   aprovação humana explícita; a validação funcional final é manual na produção.

## 5. Runbook de deploy incremental (resumo)

1. Bloco validado em `/srv/work/dev/artex` (testes/QA/revisão), commit no branch e push
   no fork.
2. Construir/publicar imagem `sha-<12>` (CI no fork ou build local).
3. Na VPS, a partir do checkout do fork no commit validado: rodar backup → trocar tag →
   `docker compose up -d --no-deps artex` → smoke.
4. Usuário valida a funcionalidade na UI de produção
   (`http://127.0.0.1:8787` / `https://vps-01.tail50bfbd.ts.net/`), incluindo a flag
   `campaign_enabled` (default `false`) e os fluxos de UI do P0b.
5. Registrar em `docs/tasks/<task-id>/SUMMARY.md`: commit, imagem/tag, backups gerados,
   comandos executados, resultado, smoke e rollback.

### Rollback (detalhe)

```bash
cd /opt/artex
# 1) Conferir imagem anterior registrada em $BK/previous-image.txt (sem imprimir .env)
# 2) Restaurar a tag anterior em /opt/artex/.env ou no override e subir só o artex:
docker compose up -d --no-deps artex
docker compose ps
curl -fsS http://127.0.0.1:8787/api/health
# 3) Schema é aditivo: o binário anterior funciona contra o schema novo.
#    Em corrupção comprovada (último recurso, perda de dados posterior ao backup, exige
#    aprovação explícita): restaurar $BK/artex.dump com pg_restore no contêiner e
#    $BK/data.tar.gz / $BK/skills.tar.gz; nunca remover o volume artex_pgdata.
```

- Se o rollback for para a imagem antiga do upstream (antes do fork), o selfupdate antigo
  ainda aponta para o upstream; nesse caso não usar o botão de update da UI e priorizar a
  correção da imagem do fork. Documentar no `SUMMARY.md`.
- Tarefas `bounty` ativas que usam o avaliador do P0 devem ser pausadas antes de um
  rollback para binário sem esse avaliador (o binário antigo não aplica orçamento).

## 6. Riscos e mitigação

- **Selfupdate puxar upstream:** mitigado por flag de desabilitação no binário do fork +
  `Repo` do fork + `ARTEX_TAG=sha-<12>` + compose/override do fork; testar no smoke que a
  rota de update não busca GitHub do upstream.
- **GHCR privado/sem login na VPS:** tornar pacote público ou usar build local; falha
  segura antes de tocar nos contêineres.
- **Origin/compose de produção ainda upstream:** atualizar antes do primeiro deploy do
  fork e registrar no backup de deploy; nunca `latest`.
- **Migrations não retrocompatíveis:** migrations aditivas/idempotentes + feature flags;
  rollback de tag deve funcionar com schema novo; dump apenas em último caso.
- **Dados em `/opt/artex/data` e `artex_pgdata`:** nunca remover volumes; backup antes de
  cada deploy; testar restauração periodicamente.
- **Segredos:** `.env` nunca é impresso, versionado ou copiado ao repositório; backups com
  permissão restrita (700/600).
- **Tailscale:** não alterar `:8443 -> 127.0.0.1:49374`.

## 7. Banco de evidências do deploy (a preencher no SUMMARY)

- Commit/tag da imagem; backup path/timestamp e checksums; tag/imagem anterior; saída de
  `/api/health`; logs de migração; contagens antes/depois; smoke da UI; flag
  `campaign_enabled` default false; procedimento de rollback testado/descrito.
