# Protocolo Farol (rascunho)

Versao: 1 (rascunho da fase 0)
Transporte: QUIC, ALPN `farol/1`, porta padrao UDP 47800
Codificacao de controle: JSON UTF-8, um envelope por frame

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
- Frame maximo de controle: 64 KiB. Midia nao passa por este canal.

## 3. Mensagens

| `t` | Direcao | Campos | Uso |
|---|---|---|---|
| `hello` | cliente/agente → servidor | `device`, `public_key`, `nonce[32]` | abrir registro |
| `hello_ack` | servidor → par | `nonce[32]`, `echo[32]`, `signature` | provar posse da chave |
| `connect` | controlador → servidor | `target`, `session`, `permissions` | pedir para alcancar o host |
| `connect_accepted` | host → controlador | `session`, `peer`, `relay?` | caminho disponivel |
| `connect_rejected` | host/servidor → controlador | `session`, `reason` | `busy`, `denied`, `unknown_device`, `unauthorized`, `version` |
| `ping` | qualquer | `nonce: u64` | manter vivo |
| `pong` | qualquer | `nonce: u64` | resposta |
| `bye` | qualquer | `session`, `reason` | encerrar |
| `error` | qualquer | `code`, `message` | falha de protocolo |

### Permissoes

`permissions` e um objeto de booleanos: `view`, `input`, `clipboard`, `files`,
`chat`. O host concede um subconjunto; o controlador so usa o que recebeu.

## 4. Handshake de sessao

1. `hello` do controlador e do host ao servidor, cada um com nonce proprio.
2. Servidor responde `hello_ack` assinando `protocol || nonce_cliente || nonce_servidor`.
3. Controlador pede `connect`; o servidor repassa ao host.
4. Host aceita ou recusa (`connect_accepted` / `connect_rejected`).
5. Os dois abrem QUIC direto (ou pelo relay) com TLS 1.3. Dentro do tunnel, cada
   lado assina `nonce_a || nonce_b || session` com a chave Ed25519, provando que
   e o dono do ID.
6. Chaves efemeras X25519 (+ ML-KEM-768 a partir da fase 1) geram o segredo da
   sessao; o trafego usa ChaCha20-Poly1305.

Nenhuma chave de longa duracao cifra trafego: ela so autentica. Assim uma
captura futura da chave nao decifra sessoes antigas.

## 5. Portas

| Porta | Protocolo | Uso |
|---|---|---|
| 47800/UDP | QUIC | sinalizacao e relay |
| 443/TCP | WSS | fallback para redes restritas (fase 5) |

## 6. Compatibilidade

- O receptor recusa versao diferente; a mensagem `error` 1 informa a versao
  suportada para permitir atualizacao.
- Campos novos entram como opcionais; remocao de campo exige versao nova.
- `serde` ignora campos desconhecidos por padrao, o que permite evolucao menor.

## 7. Pendencias

- Definir formato binario de midia (cabecalho de frame, tipo de codec, timestamp).
- Definir o protocolo de arquivos: blocos, hash por bloco, retomada.
- Definir quadro de avisos: assinatura do autor, expiracao, destinatarios.
- Definir o canal de atualizacao: manifesto assinado, janela de rollback.
