# Farol

**Acesso remoto seguro, open source e auto-hospedavel.**

[![CI](https://github.com/regispadua/farol/actions/workflows/ci.yml/badge.svg)](https://github.com/regispadua/farol/actions/workflows/ci.yml)
[![Licenca: MIT](https://img.shields.io/badge/licenca-MIT-blue.svg)](LICENSE)
[![Status: alfa](https://img.shields.io/badge/status-alfa%20inicial-orange.svg)](#roadmap)

O Farol e uma alternativa propria a RustDesk, AnyDesk e TeamViewer: voce roda o
servidor, os clientes falam direto entre si quando a rede permite, e nada passa
por infraestrutura de terceiros. Todo o codigo e MIT.

> **Status:** alfa inicial. A fase 0 entrega a estrutura, o protocolo em
> rascunho e a identidade criptografica. Ainda **nao** ha transmissao de tela.

## Recursos planejados

- Controle de tela e entrada em Windows 10/11 e Linux, com aceleracao por
  hardware quando disponivel.
- Conexao P2P com QUIC e hole punching; relay automatico quando o caminho
  direto nao existe.
- Criptografia ponta a ponta com TLS 1.3 e troca de chaves hibrida
  pos-quantica.
- Transferencia de arquivos com retomada, chat na sessao e quadro de avisos.
- Acesso nao assistido com 2FA (TOTP), permissoes por sessao e auditoria.
- Atualizacao remota assinada com Ed25519.

## Arquitetura

```mermaid
flowchart LR
    C[farol-client<br/>controlador] -- QUIC/TLS 1.3 --> S[farol-server<br/>sinalizacao + relay]
    A[farol-agent<br/>host] -- QUIC/TLS 1.3 --> S
    C -. P2P direto quando possivel .-> A
    C -. relay quando o P2P falha .-> S
```

| Componente | Papel |
|---|---|
| [`farol-core`](crates/farol-core) | Protocolo, IDs e identidade criptografica. Sem I/O. |
| [`farol-server`](crates/farol-server) | Sinalizacao (rendezvous), relay, API, quadro de avisos, atualizacoes. |
| [`farol-agent`](crates/farol-agent) | Servico residente no host: captura de tela, entrada, arquivos. |
| [`farol-client`](crates/farol-client) | Interface do controlador. |

Detalhes em [docs/arquitetura.md](docs/arquitetura.md) e no
[dossie do protocolo](docs/protocolo.md).

## Comecando

Pre-requisitos: Rust estavel (1.85+) e, no Windows, Visual Studio Build Tools
com a carga de trabalho C++.

```bash
git clone https://github.com/regispadua/farol.git
cd farol
cargo test --workspace
```

Criar a identidade do dispositivo (mostra ID e impressao digital):

```bash
cargo run -p farol-agent -- --data-dir ./dados
```

Subir o servidor:

```bash
cargo run -p farol-server -- --bind 127.0.0.1:47800
```

## Roadmap

| Fase | Entrega | Estado |
|---|---|---|
| 0 | Repositorio, licenca, protocolo, identidade, CI | em andamento |
| 1 | Sinalizacao, P2P e relay com QUIC | planejado |
| 2 | Captura e controle de tela Windows/Linux | planejado |
| 3 | Arquivos, clipboard, chat | planejado |
| 4 | Acesso nao assistido, 2FA, auditoria | planejado |
| 5 | Quadro de avisos, atualizacao assinada, instaladores | planejado |
| 6 | Wayland, multi-monitor, modo privacidade, gravacao | planejado |

## Seguranca

Leia [docs/seguranca.md](docs/seguranca.md) e o modelo de divulgacao em
[SECURITY.md](SECURITY.md). Para reportar uma falha, nao abra issue publica:
use o canal privado descrito ali.

## Licenca

[MIT](LICENSE). Sem código AGPL: o projeto e escrito do zero e so aceita
dependencias com licenca permissiva (verificado no CI por `cargo-deny`).
