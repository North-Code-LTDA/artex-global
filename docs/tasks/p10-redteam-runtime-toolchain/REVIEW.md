# REVIEW — P10

## Rodada 1 (`41362e0`) — REQUEST_CHANGES / QA PASS
- Bloqueante: bins de rede crus no PATH/guard (subfinder/dnsx/evil-winrm/chisel/nxc/impacket etc. sem extração de alvo → allow em pentest/redteam); token toolchain revogação dependia de leitura de arquivo 0600 mutável pelo agente; segredos em free-text/secret_ref/user:pass; cache deep-copy incompleto/TOCTOU; supply chain sem hashes/locks.
- Frente A QA positivos: tool i18n/migração/trigger/prompt lang/eval real Juice Shop/DVWA+Chromium sem LLM (proxy determinístico documentado).

## Rodada 2 (`2c8134e`) — REQUEST_CHANGES / QA PASS
- Guard ampliado + PATH removido/cache locks+TOCTOU/segredos redteam/registro server-side token/supply chain versões exatas; restou bypass `env -S` com prefixos/interpretadores (busybox sh -c, awk system, python -c obfuscado, scripts) e lock map sem poda/fail-open divergência.
- Frente B/C corrigiram: env -S/--split-string no início, shells/awk/intérpretes/scripts/caminho absoluto, locks refcount/prune, fingerprint divergente fail-closed, Dockerfile sem `/opt/artex-tools/bin` no PATH.

## Rodada 3 (`c8b6fb0`) — REQUEST_CHANGES / QA PASS
- Restou `prefixo + env -S` (`timeout 10 env -S "dnsx ..."`, nohup/nice/stdbuf/xargs/sudo/env -i) pulando token sem parsear → allow.
- Correção `envSplitInvocation` percorre cadeias de prefixos e expande env -S em qualquer posição (aspas/múltiplos/fail-closed), testes in/out escopo; teste concorrente cache aceita apenas erro fail-closed.

## Rodada 4/final (`87d987a`) — APPROVE / QA delta PASS
- `env -S` após prefixos fechado sem bypass evidente; PATH imagem sem binários crus; wrappers/raw por caminho absoluto; cache podado/fail-closed; token revogação server-side; segredos redteam/ref/contexto; testes focados `-count=2` PASS; reviewer APPROVE; QA PASS.
- Deploy `sha-87d987ac77de`, backup `20261226T164414Z`, smoke verde.

## Riscos residuais aceitos
- Browser/Playwright/MCP/web_search bounty hard-blocked (sem roteamento proxy/sandbox verificável; alternativa WebFetch/Bash sandbox+wrappers; P11 browser/MCP remoto isolado).
- Vault/credenciais/pivôs/SOCKS/C2 nativos via alternativa operacional (refs opacas, arquivos 0600/ambiente fora do transcript, ferramentas locais no RoE).
- Scripts/interpretadores arbitrários sem indicadores no argv e construções dinâmicas fora da inspeção estática; mitigação completa sandbox de rede/P11.
- Token file 0600 legível pelo mesmo UID em pentest/redteam não-sandbox durante o run; mapa de revogação em memória não sobrevive restart (TTL limitado); dalfox/arjun server-side bounty fail-closed.
- Supply chain transitivo npm/gem/pip sem lockfile/integrity/--require-hashes (top-level/checksums/releases pinados; alternativas documentadas); imagem ~4,9 GB.
- A/B real sem LLM: proxy determinístico HTTP/browser loopback (sem tokens/custo/juízo semântico); `go test ./server` flake ocasional TempDir mitigado em fixtures.
