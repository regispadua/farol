# Farol

**Acesso remoto seguro, open source e auto-hospedavel.**

[![CI](https://github.com/regispadua/farol/actions/workflows/ci.yml/badge.svg)](https://github.com/regispadua/farol/actions/workflows/ci.yml)
[![Licenca: MIT](https://img.shields.io/badge/licenca-MIT-blue.svg)](LICENSE)
[![Status: alfa](https://img.shields.io/badge/status-alfa%20inicial-orange.svg)](#roadmap)

O Farol e uma alternativa propria a RustDesk, AnyDesk e TeamViewer: voce roda o
servidor, os clientes falam direto entre si quando a rede permite, e nada passa
por infraestrutura de terceiros. Todo o codigo e MIT.

> **Status:** alfa inicial. Fases 0 e 1 entregues (identidade, handshake com chave
> hibrida, relay, TLS verificado e hole punching em loopback). Fase 2 em andamento:
> captura de tela real no Windows (DXGI/GDI) com H.264 (OpenH264) dentro da sessao
> cifrada; captura Linux so compilada. Primeira etapa da interface grafica (`farol-gui`):
> cliente com video e entrada e dialogo de aceite no host.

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
| [`farol-client`](crates/farol-client) | Controlador em linha de comando (CLI/headless). |
| [`farol-gui`](crates/farol-gui) | Cliente grafico (egui) e dialogo de aceite do host. |
| [`farol-capture`](crates/farol-capture) | Captura de tela: DXGI/GDI (Windows), wlr-screencopy/X11 (Linux), sintetica. |
| [`farol-codec`](crates/farol-codec) | H.264 via OpenH264 (BSD-2-Clause) e BGRA bruto de fallback. |

Detalhes em [docs/arquitetura.md](docs/arquitetura.md) e no
[dossie do protocolo](docs/protocolo.md).

## Estado atual verificado

O que esta **implementado e validado** em Rust puro (sem captura, GUI ou codecs
nativos) neste ciclo:

- Identidade Ed25519, envelope de controle e handshake com chave hibrida
  X25519 + ML-KEM-768 (`PROTOCOL_VERSION=3`, com `relay` e midia em formato binario).
- Servidor de sinalizacao com registro de IDs, relay e handshake, com teste E2E
  de dois processos.
- Transferencia de arquivo ponta a ponta (chunks, `FileAck`, SHA-256) com teste
  E2E.
- Quadro de avisos assinados (Ed25519) e anti-rollback por SemVer (verificado em
  unidade).

Falta no smoke E2E de chat/aviso/atualizacao o recebimento e a verificacao do
update no cliente.

Captura e codec (Fase 2, ver [docs/midia.md](docs/midia.md)): DXGI/GDI + H.264
validados no Windows 11 ponta a ponta; wlr-screencopy/X11 so compilados.

Refinamento de backend (Fase 6): modo privacidade (Windows, janela fora da captura),
gravacao local selada (`.frec`) e Wake-on-LAN, com permissoes proprias e auditoria;
validados em unitarios e E2E (`tests/fase9_backend.rs`). Bloqueio de entrada local,
privacidade no Linux e WOL em rede fisica nao validados.

GUI, etapa 1 (ver [docs/gui.md](docs/gui.md)):
- Cliente grafico: conexao, recentes e favoritos, senha/TOTP, video em tempo real, teclado e mouse, barra de status.
- Dialogo de aceite no host, com prazo e recusa segura.
- **Etapa 2:** motor com privacidade, gravacao, chat, arquivos, monitores e Wake-on-LAN
  integrado nesta rodada; botoes, player e telas de sessao ficam pendentes (ver
  [docs/gui.md](docs/gui.md)).

Validado com testes de estado, testes offscreen, E2E contra servidor e agente reais e uso manual no Windows 11. Nao foi executada no Linux.

- **Manual do usuario:** [docs/manual-usuario.md](docs/manual-usuario.md) — passo a passo
  de uso, cenarios, recursos da GUI, Wake-on-LAN e solucao de problemas. Inclui o manual no
  pacote da pre-beta.

O que **nao** esta implementado: VP9 e codecs por hardware, captura Wayland via
portal (GNOME/KDE), injecao de entrada no Linux, telas da segunda etapa da GUI (botoes de
privacidade/gravacao, player `.frec`, Wake-on-LAN, chat/arquivos/clipboard na tela) e
instaladores. O motor da segunda etapa (privacidade, gravacao, chat, arquivos, monitores,
Wake-on-LAN) foi integrado nesta rodada.

## Comecando

Pre-requisitos: Rust estavel (1.88+) e um compilador C (o OpenH264 e compilado do
fonte): no Windows, Visual Studio Build Tools com a carga de trabalho C++; no Linux,
`gcc`/`clang`.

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

Abrir o cliente grafico (o CLI `farol-client` continua disponivel):

```bash
cargo run -p farol-gui --release -- --server 127.0.0.1:47800 --connect <ID-DO-HOST>
```

No host, sem `--headless`, o agente pergunta ao usuario local antes de cada sessao
(`--consent-ui`, `--consent-timeout-secs`). Detalhes em [docs/gui.md](docs/gui.md).

## Roadmap

| Fase | Entrega | Estado |
|---|---|---|
| 0 | Repositorio, licenca, protocolo, identidade, CI | concluida |
| 1 | Sinalizacao, P2P e relay com QUIC | relay, TLS verificado no QUIC e hole punching coordenado entregues e testados (loopback); NAT real nao validado |
| 2 | Captura e controle de tela Windows/Linux | captura DXGI/GDI + H.264 entregues e testados no Windows; Linux so compilado; GUI etapa 1 (video + entrada) entregue; injecao Linux, VP9/hardware pendentes; GUI etapa 2 (motor) integrado nesta rodada |
| 3 | Arquivos, clipboard, chat | em andamento (arquivos ok; clipboard/chat pendentes) |
| 4 | Acesso nao assistido, 2FA, auditoria | entregue e testado (Rust puro); cofre DPAPI validado, Secret Service so compilado; aceite visual no host entregue |
| 5 | Quadro de avisos, atualizacao assinada, fallback WSS 443, instaladores | avisos, updates (download HTTPS, aplicar/reverter com `farol-update`), WSS 443 com TLS verificado entregues e testados; 443 no Linux documentada (nao validada); instaladores pendentes |
| 6 | Wayland, multi-monitor, modo privacidade, gravacao, Wake-on-LAN | backend de privacidade (Windows), gravacao e WOL entregues e testados; Wayland portal e multi-monitor pendentes; telas da GUI (etapa 2) em andamento |

## Seguranca

Leia [docs/seguranca.md](docs/seguranca.md) e o modelo de divulgacao em
[SECURITY.md](SECURITY.md). Para reportar uma falha, nao abra issue publica:
use o canal privado descrito ali.

## Licenca

[MIT](LICENSE). Sem código AGPL: o projeto e escrito do zero e so aceita
dependencias com licenca permissiva (verificado no CI por `cargo-deny`).
