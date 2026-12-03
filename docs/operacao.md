# Operacao do Farol

Guia de implantacao do servidor, TLS do fallback WSS, porta 443 no Linux e
atualizacao assinada. Estado de validacao no fim do documento.

## 1. Portas

| Porta | Protocolo | Uso |
|---|---|---|
| 47800 | UDP | QUIC: sinalizacao, relay e sessao (caminho preferido) |
| 47801 | UDP | encontro P2P (hole punching); `--punch-bind`, `--no-punch` |
| 443 | TCP | WSS: o mesmo QUIC tunelado quando UDP esta bloqueado |

Firewall (exemplo `ufw`):
`sudo ufw allow 47800:47801/udp && sudo ufw allow 443/tcp`.

## 1b. TLS do QUIC

```sh
farol-server --bind 0.0.0.0:47800 \
  --quic-cert /etc/farol/fullchain.pem --quic-key /etc/farol/privkey.pem
# cliente/agente (sem --insecure)
farol-client --connect <ID> --server 203.0.113.10:47800 --quic-name farol.exemplo.com
farol-agent --register --server 203.0.113.10:47800 --quic-ca /etc/farol/ca.pem --quic-name farol.exemplo.com
```

- Sem `--quic-cert`, o servidor reaproveita `--wss-cert/--wss-key` (a unidade systemd
  de `deploy/` ja cobre os dois); sem nenhum, autoassinado (so desenvolvimento).
- Sem `--quic-ca`, o certificado e validado contra as raizes do sistema (bom para
  Let's Encrypt). O nome padrao e o IP de `--server`; com DNS, informe `--quic-name`.
- `--insecure` so para desenvolvimento: desliga a verificacao (TOFU legado).

## 2. TLS do WSS

Servidor com certificado real (Let's Encrypt, CA corporativa):

```sh
farol-server --wss-bind 0.0.0.0:443 \
  --wss-cert /etc/farol/fullchain.pem --wss-key /etc/farol/privkey.pem
```

Sem `--wss-cert/--wss-key` o servidor usa certificado autoassinado (so desenvolvimento).
Chave aceita em PEM PKCS#8, PKCS#1 ou SEC1.

Cliente e agente:

```sh
farol-client --connect <ID> --server srv:47800 --wss farol.exemplo.com \
  --wss-ca /etc/farol/ca.pem --wss-name farol.exemplo.com \
  --quic-ca /etc/farol/ca.pem --quic-name farol.exemplo.com
```

- `--wss-ca`: CA(s) em PEM que assinam o certificado do WSS. Com ela o TLS do WSS
  e **verificado** (cadeia + nome); certificado de outra CA ou nome diferente e recusado.
- `--wss-name`: nome esperado no certificado (padrao: host de `--wss`).
- O QUIC que passa por dentro do WSS tem o proprio TLS verificado (`--quic-ca/--quic-name`,
  secao 1b); o conteudo da sessao e cifrado ponta a ponta (X25519 + ML-KEM-768).
- Sem `--wss-ca` e sem `--insecure`, o WSS e recusado.

## 3. Porta 443 no Linux

Portas abaixo de 1024 exigem `CAP_NET_BIND_SERVICE`. Opcoes, da preferida:

1. **systemd** (recomendado): `deploy/systemd/farol-server.service` concede
   `AmbientCapabilities=CAP_NET_BIND_SERVICE` so ao servico, rodando como usuario
   `farol`, com endurecimento (`ProtectSystem=strict`, `NoNewPrivileges`, etc.).
2. **setcap** no binario: `sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/farol-server`
   (refazer a cada atualizacao do binario).
3. **Proxy TCP com passthrough** (443 compartilhada com um site): encaminhe por SNI,
   sem terminar TLS, para `--wss-bind 127.0.0.1:8443`. Exemplo nginx:

   ```nginx
   stream {
     map $ssl_preread_server_name $farol_upstream {
       farol.exemplo.com 127.0.0.1:8443;
       default           127.0.0.1:8444;   # site HTTPS existente
     }
     server { listen 443; ssl_preread on; proxy_pass $farol_upstream; }
   }
   ```

   Terminar TLS no proxy e repassar WebSocket em claro **nao** e suportado: o
   servidor sempre fala TLS no WSS.

Erro tipico sem a capacidade: `nao foi possivel escutar WSS em 0.0.0.0:443
(porta 443 no Linux exige CAP_NET_BIND_SERVICE)`.

## 4. Atualizacao assinada

Mantenedor (fora das maquinas atendidas):

```sh
farol-publish new-key --out mantenedor.key          # imprime a chave publica
farol-publish sign-update --key mantenedor.key --version 0.2.0 --min-version 0.1.0 \
  --package farol-agent-0.2.0 --url https://dl.exemplo.com/farol-agent-0.2.0 --out manifest.json
```

Host:

```sh
# obtem manifesto + pacote, verifica assinatura, anti-rollback e SHA-256; nao executa
farol-update fetch --manifest https://dl.exemplo.com/manifest.json --key <hex> \
  --current-version 0.1.0 --dir /var/lib/farol/staged [--ca ca.pem]

# aplica com backup; testa o binario novo e reverte sozinho se falhar
farol-update apply --manifest https://dl.exemplo.com/manifest.json \
  --package /var/lib/farol/staged/farol-0.2.0.update --key <hex> --current-version 0.1.0 \
  --target /usr/local/bin/farol-agent --state-dir /var/lib/farol/update \
  --health-arg=--version

farol-update status   --state-dir /var/lib/farol/update
farol-update rollback --state-dir /var/lib/farol/update   # acao local explicita
```

- Origens: `https://` (raizes do SO ou `--ca` fixa), `file://`/caminho local;
  `http://` so com `--allow-http` (integridade pelo SHA-256 assinado, sem sigilo).
- Limite de tamanho: `--max-bytes` (padrao 256 MiB); manifesto ate 64 KiB.
- Anti-rollback persistente: `update-state.json` guarda a maior versao aplicada;
  manifestos abaixo dela sao recusados mesmo apos `rollback`.
- `rollback` restaura o backup apenas se o SHA-256 conferir com o registrado.
- No Windows o executavel em uso e renomeado para `<alvo>.old` e o novo entra no lugar.
- O agente aceita `--update-manifest https://...` (com `--update-ca`) e o cliente
  `--update-dir`/`--update-ca` para preparar pacotes recebidos na sessao.

## 5. Credenciais do agente no cofre do SO

Em producao, senha e TOTP do acesso nao assistido ficam no cofre do sistema
(DPAPI no Windows, Secret Service no Linux), nunca em argumento ou variavel:

```sh
# grava o hash Argon2id (senha lida da entrada padrao; minimo 8 caracteres)
farol-agent --data-dir /var/lib/farol --vault-set-password
# gera o segredo TOTP e mostra a URI otpauth uma unica vez
farol-agent --data-dir /var/lib/farol --vault-new-totp
# confere presenca (sem revelar valores)
farol-agent --data-dir /var/lib/farol --vault-status
# sobe o agente: credenciais lidas do cofre
farol-agent --data-dir /var/lib/farol --allow-device <ID> --register --server <host:porta>
```

- O cofre DPAPI e do **usuario** que roda o agente: grave as credenciais com a
  mesma conta do servico.
- Secret Service exige sessao D-Bus com keyring desbloqueado; em servidor
  headless/CI use `--vault file` (sem cifra, 0600) ciente do risco.
- Bloqueio por dispositivo: `--lockout-threshold` (5), `--lockout-secs` (300),
  `--lockout-max-secs` (3600); estado em `<data-dir>/lockouts.json`. Para liberar
  um dispositivo antes do prazo, pare o agente e remova a entrada do arquivo.

## 6. Captura e codec de video

```sh
farol-agent ... --capture auto      # dxgi -> gdi -> sintetica (Windows); wlr -> x11 -> sintetica (Linux)
farol-agent ... --capture gdi --monitor 0
farol-agent ... --openh264-lib /opt/farol/openh264-2.6.0-linux64.7.so   # binario Cisco (patentes)
farol-client --connect <ID> ... --test-screen --codec h264 --frames 30 --fps 30 --save-frame q.bmp
```

- O agente imprime `midia: ... captura: <backend>` e `codec: <encoder>`; o cliente
  recebe o mesmo em `MediaInfo`, inclusive backends que falharam e fallbacks de codec.
- Servico Windows em sessao 0 nao enxerga o desktop do usuario: DXGI falha e GDI vem
  preto. Rode o agente na sessao do usuario (tarefa agendada no logon) ate o servico
  com helper por sessao existir.
- Wayland: so compositores wlroots (`wlr-screencopy`); GNOME/KDE caem para X11
  (XWayland raramente expoe a tela inteira) ou para a fonte sintetica, com aviso.
- H.264 compilado do fonte nao tem licenca de patentes; veja `docs/midia.md`.
- `cargo run -p farol-capture --example probe -- auto 5` diagnostica a captura
  sem rede e sem gravar imagem.

## 6b. Privacidade, gravacao e Wake-on-LAN

```sh
# host: libera as acoes sensiveis (fora de `full`)
farol-agent ... --grant full,privacy,record,wake [--privacy-block-input]

# controlador
farol-client --connect <ID> ... --privacy --privacy-lease 120
farol-client --connect <ID> ... --test-screen --frames 300 --record sessao.frec
farol-client --verify-recording sessao.frec --export-h264 sessao.h264
farol-client --wol-add pc-sala --wol-mac AA:BB:CC:DD:EE:FF --wol-target 192.168.0.255 --wol-via <ID-agente>
farol-client --wol-list
farol-client --wake pc-sala            # pelo agente em `via`, ou local se nao houver
```

- `--privacy-block-input` exige o agente elevado; sem isso o host avisa
  `entrada local NAO bloqueada`.
- Gravacoes nao sao cifradas: guarde em disco cifrado e defina retencao (LGPD).
- WOL so atravessa a rede local do agente que envia; o alvo precisa de WOL ligado na
  BIOS/placa e, em Wi-Fi, raramente funciona.

## 7. Estado de validacao

| Item | Validado | Como |
|---|---|---|
| Cofre DPAPI (hash Argon2id + TOTP) e bloqueio persistente por dispositivo | sim (Windows) | unitarios + E2E `tests/fase4_cofre_bloqueio.rs` |
| Cofre Secret Service (Linux) | **nao** (so compilado) | sem ambiente Linux nesta validacao |
| Download HTTPS com CA fixa, CA errada recusada, limite, http opt-in | sim | testes unitarios e de integracao `farol-update` |
| Manifesto (agente) e pacote (cliente) por HTTPS em sessao real | sim | E2E `tests/fase6_operacao.rs` |
| apply/teste de saude/reversao automatica/rollback/piso persistente | sim (Windows) | `farol-update/tests/cli.rs` |
| WSS com certificado PEM e TLS verificado (CA + nome) | sim | unitario `farol-wss` + E2E |
| WSS na porta 443 real | sim (Windows) | teste manual da Fase 5 |
| Porta 443 no Linux via systemd/setcap/proxy | **nao** | sem ambiente Linux nesta validacao |
| Verificacao do certificado QUIC (CA valida aceita; CA errada, nome divergente, sem CA recusados) | sim | unitario `farol-net` + E2E `tests/fase7_tls_p2p.rs` |
| Hole punching coordenado, QUIC direto e fallback para relay | sim (loopback) | unitario `farol-net` + E2E `tests/fase7_tls_p2p.rs` |
| Hole punching atraves de NAT real / IPv6 | **nao** | sem ambiente com NAT nesta validacao |
| Captura DXGI/GDI + H.264 ponta a ponta (cifrado, relay e P2P) | sim (Windows 11) | unitarios `farol-capture`/`farol-codec`, E2E `tests/fase8_midia.rs`, sessao manual 1920x1080 |
| Fallbacks de midia (bruto, VP9 -> H.264, OpenH264 ausente -> bruto) | sim | E2E `tests/fase8_midia.rs` |
| Captura wlr-screencopy / X11 | **nao** (so compilado) | sem ambiente Linux nesta validacao |
| Binario OpenH264 da Cisco (`--openh264-lib`) | **nao** | binario nao baixado nesta validacao |
| Transporte binario v3 (relay QUIC, P2P, WSS) | sim | unitarios `farol-core` + E2E `tests/fase9_backend.rs` |
| Modo privacidade: janela fora da captura (Windows 11), prazo, negacao e auditoria | sim | unitario `farol-agent` (controle negativo DXGI) + E2E headless |
| Modo privacidade com `BlockInput` (agente elevado) / no Linux | **nao** | nao executado elevado; Linux nao implementado |
| Gravacao `.frec` selada, verificacao, exportacao, adulteracao | sim | unitarios `farol-core` + E2E |
| Wake-on-LAN pelo agente e local (receptor UDP em loopback), politica de destino | sim | unitarios + E2E |
| Wake-on-LAN acordando maquina fisica por broadcast | **nao** | sem maquina alvo nesta validacao |
