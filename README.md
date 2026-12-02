# Farol

**Acesso remoto seguro, open source e auto-hospedavel.**

[![CI](https://github.com/regispadua/farol/actions/workflows/ci.yml/badge.svg)](https://github.com/regispadua/farol/actions/workflows/ci.yml)
[![Licenca: MIT](https://img.shields.io/badge/licenca-MIT-blue.svg)](LICENSE)
[![Status: alfa](https://img.shields.io/badge/status-alfa%20inicial-orange.svg)](#roadmap)

O Farol e uma alternativa propria a RustDesk, AnyDesk e TeamViewer: voce roda o
servidor, os clientes falam direto entre si quando a rede permite, e nada passa
por infraestrutura de terceiros. Todo o codigo e MIT.

> **Status:** alfa inicial. Fase 0 e 1 entregues (estrutura, identidade,
> protocolo e handshake com chave hibrida; relay com teste E2E de controle).
> Fase 3 entregue parcialmente: transferencia de arquivo validada com teste
> E2E. Ainda **nao** ha captura de tela real nem interface.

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

## Estado atual verificado

O que esta **implementado e validado** em Rust puro (sem captura, GUI ou codecs
nativos) neste ciclo:

- Identidade Ed25519, envelope de controle e handshake com chave hibrida
  X25519 + ML-KEM-768 (`PROTOCOL_VERSION=2`).
- Servidor de sinalizacao com registro de IDs, relay e handshake, com teste E2E
  de dois processos.
- Transferencia de arquivo ponta a ponta (chunks, `FileAck`, SHA-256) com teste
  E2E.
- Quadro de avisos assinados (Ed25519) e anti-rollback por SemVer (verificado em
  unidade).

Falta no smoke E2E de chat/aviso/atualizacao o recebimento e a verificacao do
update no cliente.

O que **nao** esta implementado (fases 2, 4, 6, e areas de captura/codec/GUI):
captura de tela nativa, injecao de entrada, codecs H.264/VP9/AV1, GUI do
controlador, WSS no 443 e instaladores.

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
| 0 | Repositorio, licenca, protocolo, identidade, CI | concluida |
| 1 | Sinalizacao, P2P e relay com QUIC | relay, TLS verificado no QUIC e hole punching coordenado entregues e testados (loopback); NAT real nao validado |
| 2 | Captura e controle de tela Windows/Linux | planejado |
| 3 | Arquivos, clipboard, chat | em andamento (arquivos ok; clipboard/chat pendentes) |
| 4 | Acesso nao assistido, 2FA, auditoria | entregue e testado (Rust puro); cofre DPAPI validado, Secret Service so compilado; GUI pendente |
| 5 | Quadro de avisos, atualizacao assinada, fallback WSS 443, instaladores | avisos, updates (download HTTPS, aplicar/reverter com `farol-update`), WSS 443 com TLS verificado entregues e testados; 443 no Linux documentada (nao validada); instaladores pendentes |
| 6 | Wayland, multi-monitor, modo privacidade, gravacao | planejado |

## Seguranca

Leia [docs/seguranca.md](docs/seguranca.md) e o modelo de divulgacao em
[SECURITY.md](SECURITY.md). Para reportar uma falha, nao abra issue publica:
use o canal privado descrito ali.

## Licenca

[MIT](LICENSE). Sem código AGPL: o projeto e escrito do zero e so aceita
dependencias com licenca permissiva (verificado no CI por `cargo-deny`).
