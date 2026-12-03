# Protocolo Farol (rascunho)

Versao: 3 (rascunho; v2 trouxe a chave hibrida X25519 + ML-KEM-768, v3 o `relay` e a
midia em formato binario)
Transporte: QUIC, ALPN `farol/1`, porta padrao UDP 47800
Codificacao de controle: JSON UTF-8, um envelope por frame; `relay` em binario (secao 2b)

> Este documento pode mudar ate a primeira versao estavel. Mudancas
> incompativeis sobem o campo `protocol` do envelope.

## 1. Identidade

Cada dispositivo tem um par Ed25519 de longa duracao.

- Chave publica: 32 bytes, serializada em JSON como hexadecimal minusculo.
- ID do dispositivo: primeiros 16 bytes do SHA-256 da chave publica,
  exibidos em Base32 maiusculo, em grupos de quatro (`K7QX-3M2A-...`).
- Impressao digital: primeiros 8 bytes do SHA-256, em hexadecimal maiusculo,
  em quatro grupos (`A1B2-C3D4-E5F6-7890`). O usuario compara entre as duas
  pontas no primeiro uso.

O ID e derivado da chave. Trocar a chave troca o ID, entao um servidor
comprometido nao consegue substituir um par sem que a outra ponta perceba no
handshake.

O servidor tambem tem identidade Ed25519 propria. O cliente faz TOFU (confia na
primeira chave vista para aquele endereco) ou recebe a chave por configuracao.

## 2. Envelope

```json
{
  "protocol": 1,
  "message": { "t": "ping", "nonce": 42 }
}
```

- `protocol`: versao do remetente. O receptor recusa qualquer valor diferente
  do seu (`ProtocolVersion`).
- `message.t`: discriminante da mensagem.
- Frame maximo de controle: 64 KiB (prefixo de 4 bytes com o tamanho).

## 2b. Formatos binarios (v3)

Inteiros em big-endian. Um JSON sempre comeca por `{`, entao o prefixo de dois
bytes distingue os formatos; na leitura o JSON antigo continua aceito, mas um par
v2 e recusado pela versao (`VERSION`) antes de qualquer sessao.

**Envelope `relay`** (lido pelo servidor, que so encaminha):

```text
"FR" | formato u8 = 1 | tipo u8 = 1 | protocolo u16 | sessao[16] | origem[16] | seq u64 | payload
```

Cabecalho de 46 bytes; `payload` e o texto cifrado ChaCha20-Poly1305 da sessao
(tag de 16 bytes), com `seq` como contador do nonce. Formato ou tipo desconhecido
e recusado. Vale igual no relay do servidor, no QUIC direto P2P e no WSS (que
tunela os datagramas QUIC).

**Midia dentro da cifra** (so as pontas leem):

```text
"FS" | formato u8 = 1 | tipo u8 | campos fixos | dados
tipo 1 video_chunk: frame_id u64 | monitor u32 | largura u32 | altura u32 | codec u8 |
                    keyframe u8 | indice u32 | total u32 | total_len u64 | sha256[32] | dados
tipo 2 audio_chunk: stream_id u64 | offset u64 | dados
tipo 3 file_chunk : transfer_id u64 | offset u64 | dados
codec: 0 = raw_bgra, 1 = vp9, 2 = h264
```

`video_chunk` leva ate 60 KiB de dados (`VIDEO_CHUNK_MAX`); quadro de ate 64 MiB;
`total` tem de ser `ceil(total_len / 60 KiB)` e o SHA-256 do quadro inteiro e
conferido na remontagem. As demais mensagens de sessao seguem em JSON (dentro da
cifra). Medido no teste `overhead_binario_menor_que_um_por_cento`: quadro de
200 000 B ocupa 200 560 B no fio (0,28%); no JSON v2 eram 2 146 100 B.

## 3. Mensagens

| `t` | Direcao | Campos principais | Uso |
|---|---|---|---|
| `hello` | cliente/agente -> servidor | `device`, `public_key`, `nonce[32]` | abrir registro |
| `hello_ack` | servidor -> par | `server_key`, `nonce[32]`, `echo[32]`, `signature` | desafio assinado pelo servidor |
| `authenticate` | cliente/agente -> servidor | `device`, `signature` | provar posse da chave privada |
| `auth_ok` | servidor -> par | `expires_in_secs` | registro aceito |
| `connect` | controlador -> servidor | `target`, `session`, `permissions` | pedir sessao |
| `connect_offer` | servidor -> host | `session`, `from`, `from_key`, `permissions` | avisar host |
| `connect_accept` | host -> servidor | `session` | host aceitou |
| `connect_reject` | host -> servidor | `session`, `reason` | host recusou |
| `session_ready` | servidor -> ambos | `session`, `peer`, `peer_key`, `role`, `relay?`, `peer_candidates`, `punch?` | sessao pronta |
| `relay` | qualquer -> servidor -> par | `session`, `from`, `seq`, `payload` | frame opaco repassado (binario no v3, secao 2b) |
| `ping` | qualquer | `nonce: u64` | manter vivo |
| `pong` | qualquer | `nonce: u64` | resposta |
| `bye` | qualquer | `session`, `reason` | encerrar |
| `error` | qualquer | `code`, `message` | falha de protocolo |

### Permissoes

`permissions`: `view`, `input`, `clipboard`, `files`, `chat` e, desde o v3,
`privacy`, `record`, `wake` (ausentes = `false`). O host concede um subconjunto; o
controlador so usa o que recebeu. No `--grant` do host, `full` cobre as cinco
primeiras; as tres sensiveis precisam ser listadas (`full,privacy,record,wake`) ou
`all`.

### Codigos de erro

| Codigo | Nome | Significado |
|---:|---|---|
| 1 | `VERSION` | versao incompativel |
| 2 | `BAD_SIGNATURE` | assinatura/prova invalida |
| 3 | `UNAUTHORIZED` | nao autenticado ou sem permissao |
| 4 | `NOT_FOUND` | dispositivo/sessao desconhecida |
| 5 | `BUSY` | alvo ocupado |
| 6 | `LIMIT` | taxa/tamanho/recurso excedido |
| 7 | `INTERNAL` | falha interna |
| 8 | `MALFORMED` | mensagem invalida |

## 4. Handshake de registro

1. Cliente envia `hello` com `device`, `public_key`, `nonce_c`.
2. Servidor valida que `device == SHA256(public_key)[0..16]`.
3. Servidor responde `hello_ack` com `server_key`, `nonce_s`, `echo=nonce_c`,
   `signature = Ed25519(server_key, hello_ack_signing_payload)`.
4. Cliente verifica a assinatura do servidor e a chave do servidor (TOFU/pin).
5. Cliente envia `authenticate` com `signature = Ed25519(client_key, auth_signing_payload)`.
6. Servidor verifica e responde `auth_ok { expires_in_secs }`.

### Payloads assinados

`hello_ack_signing_payload`:

```text
"farol-hello-v1\0" || protocol_u16_be || nonce_c || nonce_s || device_id(16) || client_public_key(32)
```

`auth_signing_payload`:

```text
"farol-auth-v1\0" || protocol_u16_be || nonce_s || nonce_c || device_id(16) || server_public_key(32)
```

O dominio separado (`farol-hello-v1`, `farol-auth-v1`) evita reuso de assinatura
entre tipos de mensagem.

## 5. Sessao de controle

1. Controlador autenticado envia `connect { target, session, permissions }`.
2. Servidor localiza o host registrado e envia `connect_offer`.
3. Host responde `connect_accept` ou `connect_reject`.
4. Servidor envia `session_ready` para os dois lados, com `role`, `relay`, os
   candidatos UDP do par e `punch { port, token }` (um token por papel).
5. Os pares tentam caminho direto (secao 5c). Se falhar no prazo, usam `relay`.
6. Dentro do relay, `payload` e opaco e criptografado ponta a ponta (fase 1G).
7. Qualquer lado encerra com `bye`.

### Acesso governado (Fase 4, implementado e testado)

- No passo 3 o host recusa com `connect_reject { reason: unauthorized }` se o
  controlador estiver fora da lista de permitidos, e com `denied` se nao houver
  `--accept-all` nem senha de acesso nao assistido.
- Com senha/TOTP configurados, a primeira mensagem de sessao (dentro do tunel
  E2E) deve ser `access_auth { password?, totp? }`. O host responde
  `access_result { granted, permissions, reason }`. Ate `granted = true`, toda
  outra mensagem e descartada e auditada; aviso e manifesto de atualizacao so
  sao enviados depois.
- `permissions` efetivas = pedido ∩ teto do host. Mensagem fora do teto gera
  `permission_denied { action }` (`view`, `input`, `clipboard`, `files`, `chat`).
- Apos `max_auth_attempts` falhas, `access_result` com `granted = false` e o
  host descarta a cifra da sessao.
- Bloqueio por dispositivo (persistente entre sessoes): com o dispositivo
  bloqueado, o host responde `connect_reject { reason: locked }` no passo 3; se a
  sessao ja estava aberta, o `access_auth` recebe `access_result` negado e a
  sessao e descartada. Clientes antigos que nao conhecem `locked` apenas falham
  ao decodificar a recusa (a conexao nao e aceita de qualquer forma).

### Avisos e atualizacao (Fase 5, implementado e testado)

- `notice_board { notices }`: cada aviso e assinado pela chave Ed25519 dedicada do
  mantenedor (`farol-publish sign-notice`), sobre `farol-notice-v1\0 id\0 title\0 body\0 published_at`.
  O cliente verifica com `--notice-key` e recusa aviso com `published_at` mais de
  300 s no futuro.
- `update_available { manifest }`: assinatura sobre `farol-update-v1\0 version\0 min_version\0 sha256 url`.
  O cliente recusa versao abaixo de `min_version` ou da versao atual (rollback). Se
  for mais nova e houver `--update-dir`, le o pacote de `url` (`file://` por
  enquanto), confere SHA-256 e grava `farol-<versao>.update`. Nada e executado.

## 5b. Transporte de fallback (WSS, Fase 5)

- Servidor: `--wss` (TCP `0.0.0.0:443`) ou `--wss-bind <end>`; upgrade WebSocket
  apenas em `/farol`, sobre TLS 1.3.
- Cliente/agente: `--wss <host[:porta]>` (sem porta = 443). Tentam QUIC direto por
  `--quic-timeout-ms` (padrao 3000); sem resposta, abrem o WSS. `--force-wss`
  pula a tentativa direta.
- Cada mensagem WebSocket binaria carrega **um datagrama QUIC inteiro**. O
  servidor entrega o datagrama ao proprio endpoint QUIC. Tudo acima (registro,
  TOFU, handshake hibrido, cifra E2E, Fase 4) e identico nos dois transportes.

## 5c. Caminho direto P2P (hole punching, Fase 7, implementado e testado em loopback)

1. Antes do `connect`/`connect_accept`, cada lado abre um socket UDP e anuncia
   `IP-da-interface-que-sai-para-o-servidor:porta` em `candidates`.
2. Ponto de encontro: UDP na porta `punch.port` do servidor (padrao: porta do
   QUIC + 1). Do mesmo socket, cada lado envia `FPH1 || session(16) || token(16)`.
   O servidor so responde a token valido (sem amplificacao para desconhecidos):
   `FPR1 || session || token || "<endereco-observado>\n<endereco-do-par>"`.
   Quando o segundo lado chega, o servidor avisa os dois. Entradas expiram em 120 s.
3. Sondas (a cada 100 ms, para candidatos locais + enderecos observados):
   `seal(P || desafio(16))`. `seal` usa a chave P2P da sessao (derivada da chave
   E2E com dominio `farol-p2p-key-v1`), ChaCha20-Poly1305 com nonce aleatorio de
   96 bits e a direcao no AAD (sem reuso de nonce, sem reflexo).
4. Resposta: `seal(A || desafio || sha256(cert))`. O host anuncia o SHA-256 do
   seu certificado QUIC efemero; ao receber a sonda do controlador, o host
   responde e vira servidor QUIC no mesmo socket.
5. O controlador abre QUIC (ALPN `farol-p2p/1`) para o endereco que respondeu,
   aceitando **so** o certificado com aquele hash, e envia no primeiro stream
   `seal(B || exportador-TLS(32))` (rotulo `farol-p2p-bind-v1`, contexto = sessao).
   O host confere o exportador da propria conexao e responde `seal("ok")`.
   Um intermediario nao consegue repassar (exportadores diferem).
6. No QUIC direto trafegam os mesmos envelopes `relay` (cifrados E2E). O host
   so aceita `relay` da propria sessao por ele. O controlador recebe pelos dois
   caminhos e envia pelo direto; se o direto cair, volta ao relay.
7. Sem resposta em `--p2p-timeout-ms` (padrao 2000), ou com `--no-p2p`, ou com a
   sinalizacao via WSS (UDP bloqueado), a sessao segue pelo relay.

## 5d. Video (Fase 8, implementado e testado no Windows)

Mensagens de sessao (dentro do tunel E2E, como todas as outras):

| `type` | Direcao | Campos | Uso |
|---|---|---|---|
| `quality_config` | controlador -> host | `max_fps`, `bitrate_kbps`, `codec` (`h264`, `raw_bgra`, `vp9`), `frames` | pede video; `frames` ausente = 1 (clientes antigos); 0 = continuo por ate 60 s, renovado por novo `quality_config` |
| `media_info` | host -> controlador | `capture`, `capture_notes[]`, `encoder`, `codec`, `fallback?` | o que foi aberto de fato e por que o codec difere do pedido |
| `video_chunk` | host -> controlador | `frame_id`, `width`, `height`, `codec`, `keyframe`, `index`, `total`, `total_len`, `sha256`, `data` (<= 60 KiB) | fragmento de um quadro (binario no v3, secao 2b) |

- H.264: Annex B (OpenH264), I420 BT.601 faixa limitada, dimensoes pares. O primeiro
  quadro de cada pipeline e IDR; o receptor descarta P ate o primeiro IDR.
- `raw_bgra`: `width * height * 4` bytes; o receptor recusa tamanho diferente.
- `vp9` e reservado: o host atual responde com H.264 (ou bruto) e explica em `fallback`.
  O rotulo `codec` de cada fragmento e sempre o do bitstream real.
- Um stream QUIC por fragmento; os fragmentos de um quadro em paralelo, quadros em ordem.

## 5e. Privacidade, gravacao e Wake-on-LAN (Fase 6, backend implementado e testado)

| `type` | Direcao | Campos | Permissao | Uso |
|---|---|---|---|---|
| `privacy_mode` | controlador -> host | `enabled`, `lease_secs` (padrao 60, max 600) | `privacy` | liga/renova ou desliga |
| `privacy_status` | host -> controlador | `enabled`, `screen_hidden`, `input_blocked`, `expires_in_secs`, `detail` | - | estado real aplicado (tambem enviado quando o prazo vence) |
| `recording_notice` | controlador -> host | `active` | `record` | aviso de inicio/fim de gravacao local |
| `recording_ack` | host -> controlador | `active` | - | registrado na auditoria |
| `wake_on_lan` | controlador -> host | `mac`, `target?` (`ip[:porta]`, padrao `255.255.255.255:9`) | `wake` | host envia o magic packet na rede dele |
| `wake_result` | host -> controlador | `sent`, `detail` | - | resultado (ou motivo da recusa) |

- Sem a permissao o host responde `permission_denied { action }` e audita; com ela,
  audita `privacy_changed`, `recording_changed` ou `wake_requested`.
- Privacidade: uma sessao por vez; sem renovacao, o host desliga ao fim do prazo.
- `wake_on_lan`: o host so envia para IPv4 privado (RFC 1918), loopback, link-local ou
  broadcast; MAC nulo, broadcast ou multicast e recusado. Magic packet: 6 x `0xFF` +
  16 x MAC (102 bytes).

### Arquivo de gravacao `.frec` (local, no controlador)

```text
"FAROLREC" | formato u16 = 1 | registros...
registro: tipo u8 | t_ms u64 | tamanho u32 | dados | elo[32]
elo = SHA-256("farol-rec-v1\0" || elo_anterior || tipo || t_ms || tamanho || dados)   (anterior do 1o = zeros)
tipos: 1 cabecalho JSON (sessao, gravador, chave do gravador, host, inicio, versao)
       2 media_info JSON
       3 quadro: codec u8 | keyframe u8 | largura u32 | altura u32 | frame_id u64 | bitstream
       0xFE fim JSON (quadros, bytes, duracao)
selo : 0xFF | Ed25519(identidade do gravador, "farol-rec-sig-v1\0" || ultimo elo)
```

Sem selo = gravacao interrompida (o verificador aceita a parte integra e avisa);
qualquer byte alterado, registro removido/reordenado ou dado depois do selo e recusado.

## 6. Keepalive e expiracao

- Registro sem atividade expira (padrao sugerido: 45s).
- `ping/pong` mantem a conexao QUIC e o registro vivos.
- Sessao sem atividade ou com par desconectado expira por timeout do servidor.

## 7. Portas

| Porta | Protocolo | Uso |
|---|---|---|
| 47800/UDP | QUIC | sinalizacao e relay |
| 47801/UDP | encontro P2P | hole punching (`--punch-bind`, `--no-punch`) |
| 443/TCP | WSS | fallback para redes restritas (fase 5) |

## 8. Compatibilidade

- Receptor recusa versao diferente.
- Campos novos opcionais sao permitidos em versoes compativeis.
- Remocao/renomeacao de campo ou mudanca de semantica exige nova versao.

## 9. Pendencias

- Formato binario de midia: **entregue no v3** (secao 2b). Proximo passo de desempenho:
  stream QUIC continuo por pipeline de video (hoje um stream por fragmento) e
  datagramas para quadros descartaveis.
- Hole punching: entregue (secao 5c); falta validar NAT real e IPv6.
- Formato do `payload` criptografado do relay (nonce, contador, AEAD).
- Troca de chaves hibrida X25519 + ML-KEM-768: entregue no protocolo
  (`PROTOCOL_VERSION=2`, crate puro Rust `ml-kem`); teste
  `handshake_hibrido_x25519_ml_kem_768`.
- Quadro de avisos e atualizacao assinada: entregues no protocolo
  (`Ed25519` + anti-rollback SemVer); smoke E2E de chat/aviso/atualizacao a
  fechar.
