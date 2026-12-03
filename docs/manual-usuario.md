# Manual do Usuario Pratico — Farol

Este manual explica, em portugues claro, como instalar, configurar e usar o Farol
(versao `0.1.0-prebeta.1`, commit `25d1515`), em dois cenarios (teste local e uso
real entre maquinas) e como tirar duvida dos recursos da interface grafica.

- Arquitetura: [docs/arquitetura.md](arquitetura.md)
- Protocolo: [docs/protocolo.md](protocolo.md)
- Midia: [docs/midia.md](midia.md)
- Seguranca: [docs/seguranca.md](seguranca.md)
- Operacao: [docs/operacao.md](operacao.md)
- GUI: [docs/gui.md](gui.md)

## 1. Visao geral rapida (1 minuto)

O Farol e um sistema de acesso remoto proprio (estilo RustDesk/AnyDesk) em Rust puro,
com licenca **MIT**.

| Executavel | Papel |
|---|---|
| `farol-server.exe` | Servidor de sinalizacao e relay: registra IDs, aceita controles, troca de chave, relay QUIC/WSS, avisos e atualizacao. |
| `farol-agent.exe` | Agente residente (o "host" que captura): captura de tela, codec H.264, privacidade, gravacao, chat, arquivos, Wake-on-LAN, aceite de sessao. |
| `farol-gui.exe` | Controlador grafico: formulario de conexao, video em tempo real, entrada, status, recursos da Fase 6; subcomando `consent` para o dialogo de aceite no host. |
| `farol-client.exe` | Controlador pela linha de comando (o mesmo motor do GUI, sem janela). |
| `farol-publish.exe` | Publica avisos e manifesto de atualizacao assinados (mantenedor do projeto). |
| `farol-update.exe` | Cliente de atualizacao: `fetch`, `apply`, `rollback`, `status`. |

Conversacao entre os executaveis:

```
farol-client / farol-gui (controlador)  <->  farol-server (relay/TLS)  <->  farol-agent (host)
```

- **Porta padrao:** `47800` (UDP) para QUIC. Ponto de encontro do hole punching: `47801`
  (porta seguinte a do QUIC). Fallback WSS: `443` (TCP).
- **ID do host:** formato `K7QX-3M2A-...` (DeviceId derivado da chave Ed25519 do agente).
- **TLS:** certificado com CA propria ou raizes do sistema; com certificados reais, a
  verificacao e por cadeia + nome (SAN). Em desenvolvimento, `--insecure` (TOFU) ou CA
  explicita (`--quic-ca`, `--wss-ca`). Impressao digital da chave do host no controlador.

## 2. Cenario 1 — Primeiro teste local (127.0.0.1)

### 2.1 Subir o farol-server.exe

```powershell
.\farol-server.exe --bind 127.0.0.1:47800 --data-dir .farol-server
```

- `--bind <BIND>`: endereco UDP de escuta (padrao `0.0.0.0:47800`). Use `127.0.0.1:47800`
  para teste local.
- `--data-dir <DATA_DIR>`: diretorio de dados (identidade do servidor).
- `--wss`, `--wss-bind`, `--wss-cert`, `--wss-key`, `--quic-cert`, `--quic-key`,
  `--punch-bind`, `--no-punch`, `--log`: configuracoes avancadas de rede/TLS.

### 2.2 Subir o farol-agent.exe

```powershell
.\farol-agent.exe --register --server 127.0.0.1:47800 --insecure --no-p2p --data-dir .farol-agent
```

- `--register`: registra o dispositivo no servidor e aguarda conexoes.
- `--server <SERVER>`: servidor de sinalizacao (padrao `127.0.0.1:47800`).
- `--insecure`: modo desenvolvimento/TOFU (nao valida certificado TLS).
- `--no-p2p`: so usa relay do servidor (nao tenta hole punching direto).
- O ID do host aparece no log de registro (formato `K7QX-3M2A-...`).
- Para liberar permissoes especiais no host, use o teto de permissoes:

```powershell
.\farol-agent.exe --register --server 127.0.0.1:47800 --grant full,privacy,record,wake
```

(`--grant` aceita `view,input,clipboard,files,chat,privacy,record,wake` ou `full`/`all`/`none`.

### 2.3 Abrir o farol-gui.exe (controlador)

```powershell
.\farol-gui.exe --server 127.0.0.1:47800 --connect <ID_DO_HOST> --insecure --no-p2p
```

No formulario do GUI, preencha: servidor (`ip:porta`), ID do host, codec (`h264`),
quadros por segundo e taxa (`kbps`). Ao conectar, o host (agente) abre o dialogo de
aceite (ver secao 4); preencha a resposta (aceitar/recusar) para a sessao comecar.

## 3. Cenario 2 — Uso real entre dois computadores (LAN / internet)

### 3.1 Servidor em uma maquina central

```powershell
.\farol-server.exe --bind 0.0.0.0:47800 --wss --wss-bind 0.0.0.0:443 --data-dir C:\farol-data
```

- Firewalls: liberar **UDP 47800** (QUIC) e, se usar WSS, **TCP 443**. Liberar **UDP
  47801** se quiser hole punching P2P direto.
- `--wss`, `--wss-bind`, `--wss-cert`, `--wss-key`: habilita/ configura fallback WSS.
- Para exposicao real, use certificados reais (`--quic-cert`, `--quic-key`, `--wss-cert`,
  `--wss-key`) com CA propria ou raizes do sistema.

### 3.2 Maquina controlada (farol-agent): modos

**Modo assistido (com janela de aceite visual):**

```powershell
.\farol-agent.exe --server <ip-do-servidor> --consent-ui farol-gui --consent-timeout-secs 20
```

O agente chama o `farol-gui consent` para o usuario local decidir (ID do solicitante,
impressao digital e permissoes pedidas, com prazo de recusa). Esc/fechar = recusa.

**Modo nao assistido (headless / acesso com senha):**

```powershell
.\farol-agent.exe --server <ip-do-servidor> --headless
```

- `--headless`: backend headless (sem tela real; para testes/smoke).
- Para exigir credencial: `--password-hash <HASH>` (Argon2id PHC; gerar com
  `--hash-password`) ou `--totp-secret <SEGREDO>`, com `--max-auth-attempts`,
  `--lockout-threshold`, `--lockout-secs`, `--lockout-max-secs`.

### 3.3 Persistir a identidade do host

O ID do agente deriva da chave Ed25519 persistida em `--data-dir`. Use um diretorio
propriamente gravado (ex.: `C:\farol-data\agente`) para o ID nao mudar entre reinicios.

## 4. Recursos da interface (farol-gui) durante a sessao

- **Conexoes recentes/favoritos:** `gui-recents.json` (maximo 20, sem favoritos). Senhas e
  TOTP **nunca** sao gravados; sao limpos do formulario ao conectar.
- **Status da sessao:** caminho (P2P direto / Relay QUIC / Relay WSS), codec, FPS, RTT,
  resolucao, fingerprint do host e **Encerrar sessao**.
- **Modo Privacidade:** permissao `privacy` (fora de `full`); no controlador `--privacy`,
  `--privacy-lease` (padrao 60 s, maximo 600), `--privacy-hold-secs`; no host `--privacy-block-input`
  (exige elevado). Janela preta via `WDA_EXCLUDEFROMCAPTURE` no Windows.
- **Gravacao local:** `--record` (controlador; exige `--test-screen` e permissao `record`;
  o host e avisado). Verificar: `--verify-recording`; exportar H.264: `--export-h264`.
- **Chat:** `--chat <texto>` (controlador), `--clipboard` (texto de clipboard).
- **Transferencia de arquivos:** `--send-file <caminho>`, `--send`.
- **Troca de monitor:** `--monitor <indice>` (host) / `--monitor` (controlador no
  `--test-screen`).

## 5. Wake-on-LAN (wol.json)

Estrutura exata do arquivo de agenda (`wol.json`, no diretorio de dados do cliente):

```json
{
  "hosts": [
    { "name": "pc-sala", "mac": "AA:BB:CC:DD:EE:FF", "target": "192.168.0.255:9", "via": null }
  ]
}
```

- `name`: rotulo local; `mac`: MAC do alvo; `target`: `ip[:porta]` (padrao `255.255.255.255:9`);
  `via`: agente na mesma rede que envia o pacote (proxy).

Comandos:

```powershell
farol-client.exe --wol-add pc-sala --wol-mac AA:BB:CC:DD:EE:FF --wol-target 192.168.0.255:9 --wol-via <ID_DO_AGENTE>
farol-client.exe --wol-list
farol-client.exe --wake pc-sala
```

- `--wake <nome|mac>`: acorda host (nome cadastrado ou MAC literal). Com `--connect` (ou
  `via`), o agente da rede do alvo envia o magic packet (`--via <ID_DO_AGENTE>`).
- O host so envia para redes privadas/loopback/link-local/broadcast; destino publico e
  recusado. Validado com receptor UDP local.

## 6. Solucao rapida de problemas

| Sintoma | Causa provavel / acao |
|---|---|
| "ID do host invalido" | ID fora do formato `K7QX-3M2A-...`; conferir no log do agente e no servidor. |
| Falha de TLS/certificate | `--insecure` (dev) ou CA (`--quic-ca`/`--wss-ca`) / certificados reais. |
| Porta 47800 bloqueada | Firewall (UDP 47800, TCP 443 p/ WSS, UDP 47801 p/ P2P). |
| Permissao negada (privacy/record/wake) | Teto `--grant` do host exclui a permissao; usar `--grant full,privacy,record,wake`. |
| Modo privacidade sem privilegio | `--privacy-block-input` exige processo elevado (Windows); Ctrl+Alt+Del sempre libera. |

## 7. Validacao, Git e atualizacao do ZIP da pre-beta

- Na pre-beta `v0.1.0-prebeta.1` (commit `25d1515`): `cargo fmt --all --check`,
  `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace` e
  `cargo deny check` verdes.
- Git: docs `docs/manual-usuario.md` + `README.md` commitados e publicados em `origin
  main`.
- ZIP da pre-beta (`farol-v0.1.0-prebeta.1-windows-x64.zip`) passa a incluir o manual junto.
