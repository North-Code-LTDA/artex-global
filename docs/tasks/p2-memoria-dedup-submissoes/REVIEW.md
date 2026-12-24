# P2 — Code/Security Review

## Rodada 1 (commit `475462a`) — REQUEST_CHANGES
- Sanitização de segredos incompleta (JSON, cookie multi, URL userinfo, tokens curtos,
  `password is ...`, credential_ref).
- `possible_duplicate` apontava alvos inativos; fingerprint/testes de isolamento.
- Digest/ordem/limites e ingestão de facts/assets.
- Ownership de memória cross-program; submissions sem unicidade ativa concorrente e
  criação/transição incompletas.
- Export vazando `fp_endpoint`/`fp_param`/`fp_root_cause`, sem tráfego; symlink/root;
  slugs colidentes.
- UI sem flag/program_id; PATCH memória com `kind` desconhecido.

## Rodada 2 (delta `475462a..4b32012` + observações em `d033df1`) — APPROVE
- Todos os achados anteriores endereçados: PATCH memória com ponteiros e `kind` validado;
  submissions em tx + advisory lock por finding com rechecagem de ativa; sanitização e
  export redigidos; `credential_ref` rejeita material secreto; possible_duplicate só em
  alvos ativos; digest como seção delimitada dentro do bloco de campanha (caps/ordem);
  archive/restore de submissions/refs; UI condicionada à flag e `program_id`; helper
  `p2-ui` testado; export symlink-safe/root-safe e diretórios com IDs.
- Observações baixas corrigidas em `d033df1`: `os.Mkdir` concorrente (trata EEXIST),
  `reURLUserinfo` sem consumir `?`/`#`, `credential_ref` aceita `ref:`/URLs de referência,
  SUMMARY atualizado.
- Observações remanescentes (não bloqueantes): layout de diretório de export difere do
  literal da SPEC (usa IDs para evitar colisão); known_issue não altera status/duplicate;
  fingerprint sem fallback por nome; redação por padrões exige revisão humana.
