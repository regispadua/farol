# Historico de mudancas

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/).
Versionamento em [SemVer](https://semver.org/lang/pt-BR/).

## [Nao publicado]

### Adicionado

- Estrutura inicial do workspace Rust com `farol-core`, `farol-server`,
  `farol-agent` e `farol-client`.
- Identidade Ed25519 por dispositivo, com ID derivado da chave publica e
  impressao digital para conferencia manual.
- Envelope de protocolo versionado, com mensagens de registro, conexao,
  vida e encerramento.
- Agente que cria e carrega a identidade local com permissao restrita no Unix.
- CI com fmt, clippy, testes e auditoria de licencas em Linux e Windows.
- Documentacao: arquitetura, protocolo, seguranca, roadmap e comparativo com
  RustDesk e AnyDesk.
