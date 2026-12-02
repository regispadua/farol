# Arquitetura

## Visao geral

Quatro componentes, todos MIT:

1. **`farol-core`** — tipos compartilhados: envelope de protocolo, identificadores
   e identidade Ed25519. Nao faz I/O, para poder ser testado sem rede.
2. **`farol-server`** — servidor de sinalizacao (rendezvous), relay, API de contas,
   quadro de avisos e servico de atualizacao.
3. **`farol-agent`** — roda no host controlado. Captura tela, injeta entrada,
   serve arquivos, mantem a identidade do dispositivo.
4. **`farol-client`** — controlador. Abre a sessao e mostra a tela remota.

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
- **Pendente:** captura/entrada/codec/GUI (fases 2, 5 e 6), WSS na 443 e
  instaladores.

## Plataformas

| Recurso | Windows 10/11 | Linux X11 | Linux Wayland |
|---|---|---|---|
| Captura | Desktop Duplication (DXGI) | XShm | portal PipeWire |
| Entrada | `SendInput` | XTEST | portal RemoteDesktop |
| Tela bloqueada | credencial de sessao (fase 4) | logind/GDM (fase 4) | limitado pelo compositor |

Wayland exige consentimento do usuario a cada sessao em varios compositores.
Isso e limitacao da plataforma, nao do Farol; sera documentado na interface.

## Codecs

- H.264 por hardware (Media Foundation / VA-API), sem distribuir binario de codec.
- VP9 por software como padrao livre de patentes de distribuicao.
- AV1 opcional quando houver suporte de hardware.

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
| JSON no controle | legivel e versionado; binario (postcard/protobuf) so se o perfil exigir |
