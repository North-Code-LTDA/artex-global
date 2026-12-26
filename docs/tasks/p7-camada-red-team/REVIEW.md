# REVIEW — P7: Camada Red Team

## Rodada 1 (`b18ebb5`) — REQUEST_CHANGES / QA FAIL
- Alta: PUT parcial de opsec/roe/budget zerava gates; segredos brutos em
  secret_ref/attributes (`auth` ausente, aninhados); mutações em plano concluído;
  no-touch parser bypass (`//IP`, `http:/IP`, IPv6 brackets/porta); Markdown escape
  incompleto. QA FAIL pelo bloqueador `auth` + baixo secret_ref sem esquema.

## Rodada 2 (`0d18ba3`) — REQUEST_CHANGES / QA FAIL
- Merge granular no PUT, cleanup_required bloqueável após operações, imutabilidade de
  plano concluído em PUT/grafo/cleanup/PATCH/DELETE técnicas, secret_ref com esquema
  opaco, attributes escalares + regex sensível + secretValueRe, parser no-touch estrito/
  CIDR overlap, escape Markdown, TacticPhaseMap completo.
- Restou: `createRedTeamTechnique` ainda usava Ensure (POST em plano concluído com budget
  folga); CIDR no-touch truncado antes de ParseCIDR; `pass` fora da regex; teste mascarado
  por budget.

## Rodada 3/final (`e2c3f56`) — APPROVE / QA PASS
- `createRedTeamTechnique` usa `redteamEditablePlan`; teste conclui plano com budget
  default/folga e exige 409 `immutable`; ParseCIDR antes do truncamento/overlap nos dois
  sentidos; regex inclui `pass/cred/creds`; testes de domínio/API adicionados.
- QA delta final PASS; reviewer final APPROVE; suíte completa `./server` ok 249.4s
  (`p7v3_server`); db/evidence/agent/pkgs/redteam ok; frontend 33 testes/3661 chaves/6
  locales/32 rotas/0 Han.
- Deploy `/opt/artex`: tag `sha-e2c3f56dbe5e`, backup `20261226T044532Z`, smoke verde.

## Riscos residuais aceitos
- P7 é camada de plano/registro/validação/relatório; agentes redteam executam como
  pentest (sem sandbox bounty/proxy pinado) e no_touch/RoE/janela não são enforceados
  automaticamente no tráfego dos agentes em runtime.
- No-touch não resolve DNS para hostnames contra CIDRs; CIDR IPv6 em alvo/regra é
  fail-closed (rejeitado) nesta rodada; IPv6 sem brackets com porta ambígua depende de
  formato válido; regras antigas malformadas dependem da validação no PUT.
- Attributes escalares com heurística de padrões de segredo; chave neutra string pode
  conter segredo arbitrário sem padrão reconhecível (política: usar `secret_ref` com
  esquema; nunca segredo bruto). Regex por substring pode bloquear chaves benignas
  (`bypass`, `mapping`).
- Plano concluído é imutável (sem reabertura via API); concorrência conclusão vs mutação
  não é transacional/lock pessimista.
- UI/namespace `redteam` traduzido em pt-BR; demais locales em inglês (fallback).
- Tokens de API globais (inclui `redteam:write`), audit sem GC. Nenhuma campanha real/AUVP
  iniciada.
