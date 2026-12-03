# Arquitetura

## Visao geral

Quatro componentes, todos MIT:

1. **`farol-core`** — tipos compartilhados: envelope de protocolo, identificadores
   e identidade Ed25519. Nao faz I/O, para poder ser testado sem rede.
2. **`farol-server`** — servidor de sinalizacao (rendezvous), relay, API de contas,
   quadro de avisos e servico de atualizacao.
3. **`farol-agent`** — roda no host controlado. Captura tela, injeta entrada,
   serve arquivos, mantem a identidade do dispositivo.
4. **`farol-client`** — controlador em linha de comando (CLI/headless).
5. **`farol-gui`** — cliente grafico (egui + glow) e dialogo de aceite do host.
   - Usa os mesmos crates de nucleo (`farol-core`, `farol-codec`, `farol-net`, `farol-wss`) e o mesmo diretorio de identidade do `farol-client`.
   - O agente nao depende do crate: so executa o binario `farol-gui consent` como processo filho.

## Fluxo de uma sessao

```mermaid
sequenceDiagram
    participant C as farol-client
    participant S as farol-server
    participant A as farol-agent
    C->>S: Hello (id, chave publica, nonce)
    S-->>C: HelloAck assinado (nonce do servidor)
    A->>S: Hello + registro do ID
    C->>S: Connect (id alvo, permissao pedida)
    S-->>A: pedido de conexao
    A-->>C: ConnectAccepted (caminho direto ou relay)
    C->>A: handshake QUIC, TLS 1.3 + identidade Ed25519
    Note over C,A: midia e controle no caminho direto ou pelo relay
```

O servidor **nunca** ve o conteudo da sessao quando o caminho e direto. No
relay, ele encaminha pacotes criptografados ponta a ponta: nao tem as chaves.

## Transporte

- QUIC sobre UDP (`farol/1` no ALPN), porta padrao `47800`.
- Um stream de controle (mensagens do `Envelope`) e streams de midia por tipo:
  video, audio, arquivos, clipboard.
- Fallback por WSS na 443 para redes que bloqueiam UDP (fase 5).

## Por que QUIC

- TLS 1.3 embutido, sem handshake feito a mao.
- Multiplexacao sem head-of-line blocking entre video, arquivos e controle.
- Migracao de caminho: o celular troca de Wi-Fi para 4G sem derrubar a sessao.
- NAT rebinding mais simples que em TCP.

## Estado atual

- **Rust puro, entregue e validado:** envelope de controle, handshake com chave
  hibrida X25519 + ML-KEM-768, relay/rendezvous, transferencia de arquivo
  (chunks + `FileAck` + SHA-256) e quadro de avisos com anti-rollback.
- **Entregue na Fase 2 (Windows):** captura DXGI/GDI e H.264 (OpenH264) dentro da
  sessao cifrada; captura Linux (wlr-screencopy/X11) so compilada.
- **GUI etapa 1:** cliente grafico e aceite no host ([gui.md](gui.md)).
- **Pendente:** injecao de entrada no Linux, codecs por hardware/VP9, GUI etapa 2 e
  instaladores.

## GUI

```mermaid
flowchart LR
    UI[thread da janela<br/>egui] -- Command --> M[motor<br/>tokio + quinn]
    M -- EngineEvent --> UI
    M -- quadro cifrado --> D[thread de decodificacao]
    D -- ultimo quadro RGBA --> UI
    AG[farol-agent] -- processo filho --> CS[farol-gui consent]
    CS -- accept/reject/timeout --> AG
```

- O motor roda em thread propria; a janela nunca bloqueia na rede. Cancelar e imediato.
- Quadros: so o mais recente e mostrado (sem fila crescente).
- Entrada em ordem, com confirmacao do host; movimentos seguidos sao agrupados.
- O motor faz o mesmo handshake do `farol-client`: TOFU, troca de chaves hibrida, P2P opcional e WSS.

## Plataformas

| Recurso | Windows 10/11 | Linux X11 | Linux Wayland |
|---|---|---|---|
| Captura | DXGI Desktop Duplication -> GDI (validado) | `GetImage` via x11rb (so compilado; MIT-SHM pendente) | wlr-screencopy (so compilado); portal PipeWire pendente |
| Entrada | `SendInput` | XTEST | portal RemoteDesktop |
| Tela bloqueada | credencial de sessao (fase 4) | logind/GDM (fase 4) | limitado pelo compositor |

Wayland exige consentimento do usuario a cada sessao em varios compositores.
Isso e limitacao da plataforma, nao do Farol; sera documentado na interface.

## Codecs

- **Entregue:** H.264 por software via OpenH264 (BSD-2-Clause) no crate `farol-codec`,
  com fallback BGRA bruto. Build do fonte sem licenca de patentes; o binario da Cisco
  pode ser carregado com `--openh264-lib`. Detalhes em [midia.md](midia.md).
- **Pendente:** H.264/HEVC por hardware (Media Foundation / VA-API / NVENC), VP9 (libvpx)
  como padrao livre de royalties, AV1 quando houver suporte de hardware.

## Atualizacao

O agente consulta o servidor, baixa o pacote, confere o hash e a assinatura
Ed25519 do manifesto, aplica de forma atomica e mantem a versao anterior para
rollback. Nenhuma atualizacao e aceita sem assinatura valida.

## Decisoes

| Decisao | Motivo |
|---|---|
| Rust | memoria segura, binario unico, bom suporte a async e a captura nativa |
| QUIC | TLS 1.3 e streams independentes |
| Escrito do zero | requisito MIT; RustDesk e AGPL |
| egui + egui_glow sem eframe | MIT/Apache, Rust puro; o eframe puxa clipboard BSL-1.0 e as fontes embutidas OFL/UFL |
| JSON no controle, binario na midia | controle legivel e versionado; `relay` e fragmentos de midia em formato binario proprio (v3) porque o JSON expandia o bitstream ~10x |
