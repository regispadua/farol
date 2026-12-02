# Como contribuir

Obrigado pelo interesse. O Farol e um projeto pequeno e prefere poucas
contribuicoes bem revisadas a muitas apressadas.

## Antes de abrir uma mudanca

- Para correcao de falha de seguranca, **nao** abra issue publica: siga
  [SECURITY.md](SECURITY.md).
- Para recurso novo, abra uma issue descrevendo o problema antes do codigo.
- Para correcao pequena (typo, teste, documentacao), pode ir direto ao PR.

## Ambiente

```bash
rustup toolchain install stable
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
cargo fmt --all
```

No Windows e preciso Visual Studio Build Tools com a carga C++. No Linux,
`build-essential` e `pkg-config`.

## Regras de codigo

- Rust 2024, sem `unsafe` fora de crates de plataforma que exijam (e nesse caso
  com comentario de seguranca justificando).
- `farol-core` nao faz I/O e nao depende de `tokio`.
- Toda mensagem de protocolo nova precisa de teste de ida e volta.
- Texto voltado ao usuario em portugues; nomes de codigo em ingles.
- Dependencia nova: precisa ser MIT/Apache-2.0/BSD/ISC e passar no `cargo-deny`.

## Commits

Use Conventional Commits curtos: `feat(core): ...`, `fix(agent): ...`,
`docs: ...`, `test: ...`, `chore: ...`.

## Pull request

- Um assunto por PR.
- Descreva o problema, a solucao e como testou.
- Se mexer no protocolo, atualize `docs/protocolo.md` e suba a versao quando a
  mudanca quebrar compatibilidade.

## Licenca das contribuicoes

Ao enviar um PR voce concorda em licenciar sua contribuicao sob a licenca MIT
deste repositorio.
