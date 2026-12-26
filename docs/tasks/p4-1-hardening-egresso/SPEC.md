# SPEC — P4.1/P1.3: Hardening de egresso isolado, broker de tokens e toolchain seguro

## Objetivo
Fechar o gate obrigatório antes de qualquer campanha/tarefa real: em modo bounty/campanha,
nenhum código executado por agentes/ferramentas (Bash, scripts, custom tools, wrappers,
processos filhos, cópias/symlinks de binários, sockets diretos) pode alcançar a internet
diretamente. Todo egresso passa pelo proxy pinado/guard; credenciais de proxy e wrapper
são emitidas por run, entregues por broker 0600, usadas só em memória e revogadas ao fim,
sem aparecer em env/BashEnv/prompt/transcript. MCP/browser/Playwright/web_search ficam
desabilitados em bounty, templates `nuclei` são embutidos de forma pinada, falsos
positivos do scanner de binários brutos são reduzidos, o traceback do `ffuf` com URL
malformada é eliminado e o deploy incremental em `/opt/artex` tem backup/smoke/rollback.

## Critérios de aceite
1. **Isolamento real de execução (sidecar)**
   - Serviço `sandbox` no compose, mesma imagem, somente na rede Docker `sandbox_net`
     (`internal: true`), sem rota externa e sem segredos/DB/LLM env.
   - Bash de tarefas bounty (worker/planner/mainagent/verifier/triggered chat) executado
     apenas no sidecar; `shell_*` omitidos em bounty; background tasks SDK desabilitados;
     custom `command`/`script` em bounty também vão ao sidecar; custom `http` e WebFetch
     usam o proxy pinado sem fallback direto.
   - Sidecar: cada run recebe UID único não privilegiado e GID da tarefa/sessão;
     `iptables` (owner match) permite apenas TCP 127.0.0.1 para o proxy/API loopback do
     próprio run e rejeita todo o resto (inclusive root-owner loopback de teste e rede
     interna); processos remanescentes do UID são mortos ao fim; workspace da tarefa
     isolado por GID (`0770`+setgid/outros 0) sem leitura cruzada entre tarefas; raw
     binaries ficam ocultos por tmpfs (`/opt/artex-tools/bin`, `/opt/sqlmap`).
   - Testes negativos reais em container descartável (CAP_NET_ADMIN): Python raw socket,
     `curl --noproxy`, `nc`, `/dev/tcp`, symlink/cópia de binário e acesso direto a porta
     raiz bloqueados; requisição via proxy local do run permitida; falha se o sidecar
     estiver ausente (fail-closed, nunca fallback local).
2. **Broker de credenciais (P1.3)**
   - Proxy de egresso aceita tokens efêmeros (`IssueToken(taskID, ttl)`) com expiração e
     revogação explícita (`RevokeToken`, `ForgetTask`); também escuta em Unix socket 0600
     compartilhado (diretório 0700).
   - Por run, o servidor grava grant JSON 0600 (task/intent/proxy token/tool token/CA/exp)
     no diretório de grants 0700, consumido e removido pelo runner; o corpo RPC não contém
     segredos; tokens são revogados no retorno/cancelamento.
   - Worker/planner/main/chat não recebem token de proxy/wrapper em `BashEnv`/prompt/env;
     `toolchainEnv` não contém token; WebFetch/custom HTTP obtêm credencial efêmera em
     memória por requisição; authorize do toolchain não devolve `proxy_url` com token.
   - Testes verificam ausência de token em env/`/proc/self/environ`, grant 0600 não
     legível pelo filho, token de proxy válido durante o run e 407 após revogação, token
     de wrapper válido durante o run e inválido após revogação, expiração de TTL.
3. **Toolchain segura**
   - Wrapper `artex-bounty-tool` não executa binários localmente: envia requisição
     estruturada ao `/api/toolchain/exec` via broker loopback (token injetado pelo
     runner); o servidor revalida campanha/task bounty, flags (toolchain/active), kill
     switch, política/escopo/exclusões, allowlist de datasources passivas, wordlist
     basename+realpath, templates, parâmetros e timeout, monta argv fixo sem shell e
     executa o binário pinado.
   - Ferramentas HTTP/ativas recebem credencial de proxy efêmera em env/argv do processo
     confiável e o token é redigido de stdout/stderr; passivas/DNS só rodam com allowlist
     explícita; nunca criam findings.
   - Templates `nuclei` v10.5.4 embutidos na imagem com SHA-256 verificado em build;
     wrapper falha claramente sem templates; `ffuf` com URL malformada retorna JSON sem
     traceback; scanner de binários brutos reduz falsos positivos por menção em dados
     (`grep nuclei`, `python -c print('nuclei')`, `node -e console.log('ffuf')`,
     `awk print`, `$(grep nuclei)`, `xargs cat`, pipe benigno) mantendo bloqueio de
     invocação/execução inline suspeita e caminho raw.
4. **MCP/browser/Playwright/web_search**
   - Hard-block em bounty independentemente do toggle diagnóstico legado
     (`bounty_nonproxy_tools_enabled` continua aceito na API/UI mas não reabilita);
     defesa adicional no `checkEgress` para nomes MCP/browser/Playwright.
5. **Deploy e regressão**
   - Dockerfile instala `iptables` e copia templates pinados; compose adiciona sidecar,
     rede interna, mounts de trabalho/run 0600 e capacidades mínimas (sem privilégio).
   - `deploy-prod.sh`: sincroniza compose validado, prepara dirs, sobe com
     `--remove-orphans`, smoke verifica container/socket do sidecar e logs sem
     panic/fatal; rollback restaura compose/override do backup e remove órfãos.
   - Suítes Go/frontend existentes continuam verdes; QA independente + reviewer
     obrigatórios; sem campanha real contra AUVP.

## Fora de escopo / residuais documentados
- Modos legado pentest/chat e o endpoint admin `POST /api/tools/custom/test` continuam
  execução local por design (não são execução de agente de campanha; admin já controla o
  servidor); documentar no LOTE_PROGRAM.
- DNS ativo via `dnsx` é executado pelo servidor confiável com allowlist de escopo e rate
  fixo no wrapper (sem contabilização por consulta no servidor).
- Scanner pré-tool permanece defesa em profundidade, não barreira dura; binários raw não
  existem no sandbox e o egresso é proxy-only.
- Sidecar compartilha o kernel do host (container com capabilities mínimas); sandbox
  image contém o binário ARTEX mas nenhum segredo/DB.
