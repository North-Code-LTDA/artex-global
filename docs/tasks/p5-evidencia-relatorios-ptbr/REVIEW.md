# P5 — Revisão independente de código/segurança

Data: 2026-12-26. Commit revisado (rodada 1): `f43b36b` (`feat(p5)`).

## Rodada 1 — REQUEST_CHANGES

Resumo do reviewer: base P5 bem coberta nos pontos críticos de segurança (rotas novas sob
JWT + campaign flag, download autenticado, ZIP sem traversal/slip, validação de
placeholders/templates, redação dos padrões principais, gate verified servidor+DB,
migração aditiva/idempotente, boa cobertura pt-BR/6 locales). Sem bloqueador explorável
direto, mas com um defeito alto de corretude e médios de contrato/regra.

| Severidade | Achado | Correção aplicada |
|---|---|---|
| Alto | `evidence/auto_bind.go`: `Traffic.Page` com `LIKE` + `LIMIT 200 ASC` podia retornar 200 trocas antigas/ruidosas e descartar todas na janela, perdendo tráfego relevante; host/`LIKE` sem âncora exata permitia substring. | Consulta SQL direta no índice de tráfego com `lower(host)=?`, janela temporal no SQL e prefiltro de path (padrões ancorados + escape `LIKE`), `ORDER BY ts ASC, id ASC LIMIT 2000`, mantendo checagem exata de host/path em Go. Teste adicionado com 250 trocas antigas ruidosas + trocas recentes. |
| Médio | `evidence/auto_bind.go`: iteração de `target.hosts` em map (ordem aleatória) tornava a seleção não determinística com múltiplos hosts e cap 5. | Hosts ordenados e candidatos coletados por janela e ordenados globalmente por `(ts, id)` antes de aplicar o cap; teste multi-host com 6 candidatos/cap 5 valida exatamente os 5 mais antigos. |
| Médio | `evidence/store.go`: auto-bind rodava incondicionalmente no `Record` mesmo com flags/campanha off (mudança de comportamento legado). | Hook `evidence.AutoBindEnabled` (default nil/off) injetado pelo servidor como `campaignEnabled`; `Store.Record` só auto-vincula quando o hook está ligado; endpoints/hooks P5 seguem gated por campanha. Teste liga/desliga hook e valida legado sem auto-bind. |
| Médio | `report/templates.go`: watermark de rascunho era decidido por `strings.Contains(res, aviso)`, podendo ser suprimido por conteúdo do alvo em template custom sem `{{.DraftNotice}}`; vídeo BugPay idem por substring da URL. | Watermark de rascunho sempre prefixado quando `!Final` (placeholder `DraftNotice` não é mais necessário no default e não decide nada); vídeo BugPay anexado quando o template não referencia estruturalmente `{{.Video}}` (AST). Testes injetam aviso/URL no conteúdo do alvo e confirmam que não suprimem. |
| Médio | `{{.BundleVersion}}` nunca preenchido (sempre 0) porque a versão era calculada após renderizar o relatório. | `nextVersion` calculado antes da renderização dentro da transação e atribuído a `FindingData.BundleVersion`; teste custom `v{{.BundleVersion}}` em preview/bundle v1/v2. |
| Baixo | Gate de `final` decidido fora da transação do bundle/relatório; `opts.Final` confiado pelo pacote evidence. | `BundleOptions.VerificationGateEnabled`; `loadBundleContent` recalcula `final` a partir de `findings.verification_status` lido na mesma transação; servidor passa gate + fallback legado `!gate`. Teste com gate on e status alterado valida rascunho/final. |
| Baixo | Anexos tinham `BYTEA` carregado em preview/relatórios agregados (até 25 MiB/finding) sem necessidade. | `loadBundleContent(..., includeAttachmentData)` carrega bytes apenas na criação do bundle; preview/relatório/agregados usam somente metadados. |
| Baixo | Edição manual do ledger não conseguia limpar campos (patch vazio era ignorado). | Novo `SubmissionPatch` com presença explícita + `ClearAmount` e `UpdateSubmissionPatch`; handler PATCH usa ponteiros (`*string`) e `clear_amount`; UI envia campos vazios/`clear_amount: true`. `UpdateSubmission` legado mantém semântica anterior. Testes DB + API de limpeza/auditoria. |
| Baixo | `Content-Disposition` do ZIP montado com `fmt.Sprintf` usando plataforma do DB. | `OpenFindingBundle` valida/normaliza plataforma e hash; download usa `mime.FormatMediaType`. |
| Baixo | Respostas JSON de preview/relatórios/anexos/auditoria sem `Cache-Control: no-store`. | Helper `writeP5JSON` adiciona `Cache-Control: no-store` e `X-Content-Type-Options: nosniff` em todas as respostas JSON P5 (templates, relatórios, evidência, anexos, submissões/auditoria). Teste de headers no preview. |
| Baixo | Heurística de redação curta para headers/query exóticos (`X-Custom-Auth`, `Authentication`, `?pass=`, `?credential=`). | `sensitiveHeaderName`/`sensitiveQueryKey` por tokens/sufixos/preffixos; testes ampliados para headers/query customizados. Limitação regex documentada permanece. |
| Baixo | Documentação de QA/REVIEW ausente. | `TEST_REPORT.md`/`REVIEW.md`/`PROJECT_CONTEXT.md` atualizados antes do deploy; QA independente executado. |

Riscos/limitações aceitáveis registrados no relatório: redação por regex (falsos
positivos/negativos residuais; anexos imagem/PDF exigem revisão manual), sem GC próprio
de bundles órfãos, heurística de auto-bind por host+path+janela (sem atribuição por tarefa
no índice), flags P3/P4 default off e gates P4.1/P1.3 abertos para campanha real.

## Rodada 2 (commit `07313e5`) — APPROVE

Re-review confirmou que todos os achados altos/médios da rodada 1 foram corrigidos sem
regressão relevante de segurança/corretude: auto-bind SQL exato/janela/determinístico com
hook por campanha; watermark sempre prefixado e vídeo por AST; `BundleVersion`; gate
`final` transacional; anexos `BYTEA` só no bundle; `SubmissionPatch`/`clear_amount` com
auditoria; redação ampliada (pass/sid/PHPSESSID/signature/tags/input/Bearer curto/header
dobrado); `Content-Disposition` via `mime.FormatMediaType`; `no-store`/nosniff; agregado
vazio não-final; manifesto `redaction.reviewed=true`; ReportTab recarrega ao trocar
plataforma.

Baixos residuais aceitos/registrados (sem bloqueio):
- auto-bind: prefiltro `url LIKE` + `LIMIT 2000` por host/janela ainda pode ter perda de
  recall em volume extremo >2000 URLs com prefixo do path/encoding divergente (match exato
  em Go é autoridade; segurança preservada);
- redação heurística conservadora pode gerar falsos positivos em texto técnico
  (`bypass=`, `design=`, `incredible=`, “Bearer token”); tradeoff fail-closed documentado;
- `PATCH /api/submissions/{id}`: string vazia presente agora limpa explicitamente o campo
  (mudança de contrato documentada; `UpdateSubmission` legado preservado); `platform`
  vazio presente retorna 400;
- `{{.DraftNotice}}` permanece na allowlist/UI por compatibilidade, mas é no-op/deprecated
  (watermark é sempre prefixado pelo renderer);
- documentação de fechamento (QA final/pós-deploy) a atualizar antes/depois do deploy.

Checklist final: [x] corretude/casos de borda; [x] testes/cobertura P5; [x] segurança e
segredos (com limitações residuais); [x] performance (sem BYTEA em relatórios/agregados);
[x] manutenibilidade; [x] documentação de código/contratos (pendente apenas registrar QA
follow-up/deploy).

