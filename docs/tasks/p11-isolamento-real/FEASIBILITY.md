# P11 — Feasibility & decisão arquitetural (Lote 5)

## Diagnóstico (2026-12-26)
- **Sidecar atual:** `artex-sandbox-1` roda com `cap_drop: ALL` + `CHOWN, DAC_OVERRIDE,
  FOWNER, KILL, NET_ADMIN, SETGID, SETUID`, `no-new-privileges`, seccomp/AppArmor default,
  `pids_limit: 512`, redes internas, iptables por UID, tmpfs em `/opt/artex-tools/bin` e
  `/opt/sqlmap`, UID/GID únicos por run/task, grant one-shot 0600 via socket.
- **Teste `unshare -Urn true` dentro de container equivalente ao sidecar (cap_drop ALL):**
  `Operation not permitted` (user/net/PID/mount namespaces indisponíveis sem
  `CAP_SYS_ADMIN`/seccomp custom).
- **Host:** `kernel.unprivileged_userns_clone=1`, `max_user_namespaces=47689`,
  `unshare -Urn true` funciona no host; cgroup v2; AppArmor habilitado.
- **Teste em container:** com `--security-opt seccomp=unconfined --cap-drop ALL
  --no-new-privileges --network none`, root ainda falha em `uid_map` (`EPERM`), mas
  **usuário não-root (65534) cria user+net namespace com sucesso (`exit 0`)**.
- **Implicação:** namespaces por run são viáveis sem Docker socket/SYS_ADMIN se o launcher
  do sidecar fizer fork + setuid para uid não privilegiado e criar user/PID/mount/ipc/uts
  namespaces com seccomp próprio (perfil permitindo `unshare`/`clone(CLONE_NEW*)`),
  rootfs/tmpfs privados e proxy forwarder via FD/socket Unix. Ainda requer protótipo e
  endurecimento (rootfs template, pivot_root, cgroup, seccomp/AppArmor, broker de segredos).
- **Risco de opções mais simples:** montar `/var/run/docker.sock` no servidor/sidecar ou
  rodar sidecar `privileged`/`CAP_SYS_ADMIN` equivale a root no host e não é aceitável
  sem proxy/orquestrador restrito.

## Opções para decisão do usuário
### Opção A (recomendada) — Sandbox rootless por run dentro do sidecar atual
- Runner root apenas prepara UID/GID/workspace; faz fork+setuid para uid launcher não-root;
  child cria user+PID+mount+ipc+uts (+opcional net) namespaces via `unshare`/`clone` com
  seccomp customizado; monta rootfs mínimo/tmpfs privado, `pivot_root`/chroot, `proc` privado,
  workspace limitado; executa tools/scripts/interpretadores/MCP/browser sob ese namespace;
  rede continua proxy-only via iptables por UID ou netns com proxy forwarder via FD/socketpair.
- Prós: sem Docker socket, sem `privileged`/`SYS_ADMIN` no host, reutiliza broker/egress;
  elimina `/proc` entre runs e confina rootfs/mounts para código arbitrário.
- Contras: engenharia de runner/namespace/rootfs/seccomp significativa; depende de userns
  não-root + seccomp custom + AppArmor compatíveis no host/container; precisa prototipar
  em Docker real antes de produção; netns+proxy via FD mais complexo que manter iptables.
- Esforço: alto (P11 completo), risco de compatibilidade médio; caminho mais seguro.

### Opção B — Containers irmãos por run via orquestrador/proxy Docker restrito
- Orquestrador dedicado no host (ou Docker socket proxy com allowlist estrita: criar/iniciar/
  executar/matar/apagar containers de imagem fixa, redes fixas, sem build/host binds/privileged)
  cria `artex-run-<id>` por run (namespaces cgroup/seccomp/AppArmor completos, rede interna
  proxy-only, rootfs read-only, limites mem/cpu/pids).
- Prós: isolamento mais forte/standard e cgroup nativo; browser/MCP/Playwright em container
  próprio; menos código kernel-específico no runner.
- Contras: superfície de controle Docker (precisa proxy/orquestrador seguro; nunca socket
  direto no servidor), latência/overhead por run, complexidade operacional/de deploy; imagem
  por run ~grande (4.9GB) exige cache/overlay.

### Opção C — Sidecar privilegiado/`CAP_SYS_ADMIN` + runc aninhado
- Prós: implementação mais direta de containers aninhados.
- Contras: maior risco ao host (SYS_ADMIN/privileged + mounts/seccomp), contraria menor
  privilégio; **não recomendada**.

### Opção D — Manter modelo atual e apenas melhorar guard estático
- Prós: baixo esforço imediato.
- Contras: **não atende P11** (interpretadores/scripts arbitrários, `/proc` entre runs,
  rootfs/host file visibility, browser/MCP routing); rejeitada para campanha real.

## Dependências P12/P13
- **P12 (vault/pivôs/toolchain):** cofre criptografado (AES-GCM) com chave mestra fora do
  container de agente (host file 0400 ou serviço separado; nunca no env do agente),
  injeção efêmera via broker por run, auditoria/revogação; sessões/pivôs/SOCKS/C2 requerem
  o isolamento definido em P11 para listeners/port-forwarding seguros; wrappers
  impacket/NetExec/certipy/BloodHound/nmap/chisel/ligolo/Metasploit etc. server-side/JSON;
  lockfiles transitivos npm/gem/pip + SBOM e otimização de camadas sem perder ferramentas.
- **P13 (eval real com LLM + auditoria):** requer provider LLM configurado e orçamento
  autorizado (hoje não há LLM configurado nos testes locais), labs locais Juice Shop/DVWA/
  WebGoat/vulhub/AD; múltiplas repetições/seeds; métricas reais de tokens/custo/FP/
  verificação/dedup/exploit; checklist final de capacidades e runbook de pré-voo AUVP (sem
  iniciar campanha real).

## Decisão necessária antes de implementar P11
Escolher **A**, **B** ou **C/D** (recomendação: **A**, com protótipo de namespace rootless e
seccomp custom antes de migrar o runner; se o protótipo falhar no host, fallback **B** com
orquestrador restrito). Também confirmar para P13 o provider/modelo LLM e orçamento máximo
de avaliação local.
