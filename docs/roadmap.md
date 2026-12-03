# Roadmap

## Fase 0 - Fundacao (atual)

- [x] Repositorio, licenca MIT, README e documentos
- [x] Workspace Rust com os quatro componentes
- [x] Identidade Ed25519, IDs derivados da chave, impressao digital
- [x] Envelope de protocolo versionado com validacao
- [x] CI: fmt, clippy, testes, auditoria de licencas
- [ ] Revisao do documento de protocolo antes da fase 1

## Fase 1 - Conexao

- [x] Servidor de sinalizacao QUIC com registro de IDs
- [x] Handshake com desafio assinado e nonces
- [x] Hole punching UDP coordenado pelo servidor (ponto de encontro `farol-net`, porta do
  QUIC + 1) e QUIC direto controlador <-> host com certificado efemero fixado e vinculo a
  chave E2E; fallback automatico para o relay no prazo (`--p2p-timeout-ms`, `--no-p2p`).
  Validado em unitarios e E2E `tests/fase7_tls_p2p.rs` **em loopback**
- [ ] Hole punching atraves de NAT real (cone/simetrico) e IPv6: **nao validado** (sem
  ambiente com NAT nesta rodada); NAT simetrico tende a cair no relay
- [x] Troca de chaves hibrida X25519 + ML-KEM-768 (implementada + teste unitario)
- [x] Teste de integracao: dois processos, uma sessao de controle

## Fase 2 - Tela e entrada

- [x] Captura Windows: DXGI Desktop Duplication (`DuplicateOutput1` BGRA, FP16 -> sRGB,
  reabre em `ACCESS_LOST`) com fallback GDI e fonte sintetica explicita (`farol-capture`).
  **Validado** no Windows 11 (unitario, E2E `tests/fase8_midia.rs`, sessao real 1920x1080)
- [ ] Captura Linux: wlr-screencopy (Wayland wlroots) e X11 `GetImage` implementados em
  Rust puro e **so compilados** (`--target x86_64-unknown-linux-gnu`); sem execucao em
  distro real. GNOME/KDE (portal ScreenCast + PipeWire) e MIT-SHM pendentes
- [x] Codec H.264 por software (OpenH264, BSD-2-Clause, compilado do fonte) com fallback
  BGRA bruto e aviso honesto (`MediaInfo.fallback`); quadros fragmentados e cifrados E2E.
  Validado em unitarios, integracao com a cifra e E2E (relay e P2P). Sem cobertura de
  patentes no build do fonte: `--openh264-lib` aceita o binario da Cisco (ver `docs/midia.md`)
- [ ] VP8/VP9 (libvpx: exige nasm/msys, nao integrado; pedir VP9 entrega H.264 com aviso)
- [ ] H.264/HEVC/AV1 por hardware (Media Foundation, VA-API, NVENC)
- [x] Transporte binario de midia (protocolo v3): envelope `relay` e `video_chunk`/
  `audio_chunk`/`file_chunk` em formato binario versionado (`farol-core::wire`), mesma cifra
  E2E, fragmentos de ate 60 KiB. Quadro de 200 KB: 200 560 B no fio (0,28%) contra
  2 146 100 B no JSON v2. Validado em unitarios e E2E pelo relay QUIC, QUIC direto P2P e
  fallback WSS (`tests/fase9_backend.rs`)
- [ ] Injecao de entrada: Windows (`SendInput`) existe sem teste automatizado; Linux pendente
  (uinput/libei). `--headless` agora nunca injeta no desktop real
- [x] Janela do controlador (`farol-gui`, etapa 1).
  - Video H.264/bruto em tempo real, teclado e mouse em coordenadas do quadro (escala proporcional no host) e barra de status (caminho, codec, FPS, RTT).
  - Qualidade (codec/FPS/bitrate) escolhida antes de conectar.
  - Validado em offscreen e E2E (`crates/farol-gui/tests`) e manualmente no Windows 11 (build de depuracao).
- [ ] Ajuste de qualidade durante a sessao na GUI
- [ ] Multi-monitor na mesma sessao (hoje um monitor por `--monitor`), cursor e rotacao

## Fase 3 - Colaboracao

- [x] Transferencia de arquivos com retomada e hash (implementada; SHA-256 + chunks + smoke E2E ok)
- [ ] Clipboard bidirecional
- [ ] Chat da sessao (protocolo e motor da GUI entregues nesta etapa; GUI pendente)
- [ ] Sessao de audio

## Fase 4 - Acesso governado

- [x] Acesso nao assistido com senha Argon2id (m=19 MiB, t=2, p=1; hash PHC; `--hash-password`)
- [x] TOTP RFC 6238 (SHA-1, 6 digitos, 30 s, tolerancia +-1 janela; vetores da RFC testados)
- [x] Credenciais trafegam so no tunel E2E (`AccessAuth`/`AccessResult`); servidor nao as ve
- [x] Bloqueio por tentativas (`--max-auth-attempts`, padrao 3)
- [x] Permissoes por sessao (teto `--grant`, intersecao com o pedido) e `PermissionDenied`
- [x] Lista de dispositivos permitidos (`--allow-device`, recusa `Unauthorized`)
- [x] Auditoria de conexoes, autenticacao, negacoes e arquivos recebidos (JSON Lines encadeado por SHA-256; agente recusa iniciar com trilha adulterada)
- [x] Validado: testes unitarios em `farol-core`/`farol-agent` e E2E `tests/fase4.rs`
- [x] Cofre de credenciais (`farol-vault`): hash Argon2id e segredo TOTP lidos do cofre do SO,
  sem argumento/variavel em producao (`--vault-set-password`, `--vault-new-totp`,
  `--vault-status`, `--vault-clear`); DPAPI no Windows **validado** (unitario + E2E
  `tests/fase4_cofre_bloqueio.rs`); fallback `--vault file` para CI/headless validado
- [ ] Secret Service no Linux: implementado e **so compilado** (`--target x86_64-unknown-linux-gnu`);
  execucao real com GNOME Keyring/KWallet ainda nao validada
- [x] Bloqueio temporario por dispositivo entre sessoes e reinicios (`lockouts.json`,
  `--lockout-threshold` 5, `--lockout-secs` 300 dobrando ate `--lockout-max-secs` 3600;
  `ConnectReject Locked`); reconectar nao zera o contador. Validado em E2E no Windows
- [x] Prompt de aceite na tela do host (`farol-gui consent`).
  - Mostra o ID, a impressao digital e as permissoes pedidas.
  - Esc, fechar, prazo ou falha resultam em recusa. Auditado como `consent_prompt`.
  - Validado em E2E (aceitar, recusar, prazo e programa ausente) e com clique real no Windows 11.
- [ ] Politicas de aceite por dispositivo
- [ ] Aceite com o agente como servico do Windows (sessao 0 nao tem desktop; hoje recusa)

## Fase 5 - Operacao

- [x] Quadro de avisos assinado com chave Ed25519 dedicada do mantenedor (`farol-publish`), aviso forjado e aviso datado no futuro recusados; E2E `tests/fase5.rs`
- [x] Atualizacao remota com manifesto assinado: anti-rollback SemVer, versao minima, SHA-256 do pacote, preparo em `--update-dir` **sem executar**; rollback e pacote adulterado recusados em E2E
- [x] Fallback WSS na 443 (`farol-wss`): QUIC tunelado em WebSocket/TLS quando UDP esta bloqueado; E2E com UDP descartado e teste manual na porta 443 real (Windows)
- [x] Download HTTP(S) de manifesto (agente) e pacote (cliente/`farol-update`), mantendo `file://`; `http://` so com opt-in; CA fixa ou raizes do SO; limite de tamanho
- [x] Aplicacao com backup, teste de saude e reversao automatica; `rollback` manual; anti-rollback persistente (`farol-update`) - validado no Windows
- [x] TLS do WSS com certificado PEM real (`--wss-cert/--wss-key`) e verificacao por CA + nome no cliente/agente (`--wss-ca/--wss-name`)
- [x] Porta 443 no Linux: guia `docs/operacao.md` e unidade `deploy/systemd/farol-server.service` (CAP_NET_BIND_SERVICE) - **nao validado em Linux**
- [x] Verificacao do certificado QUIC: servidor com `--quic-cert/--quic-key` (ou reaproveita
  `--wss-cert/--wss-key`); cliente/agente validam cadeia + nome com `--quic-ca/--quic-name`
  ou raizes do sistema. `--insecure` vira modo explicito de desenvolvimento/TOFU legado.
  CA valida aceita, CA errada/nome divergente/sem CA recusados em unitarios e E2E
- [ ] Atualizacao automatica do agente em execucao (hoje `farol-update` e acionado pelo administrador)
- [ ] Instaladores MSI e pacotes deb/rpm

## Fase 6 - Refinamento

Backend entregue nesta rodada; telas e botoes ficam para a fase de GUI.

- [ ] Wayland via portal (wlr-screencopy ja implementado, so compilado)
- [x] Modo privacidade (backend): permissao `privacy` (fora de `full`), prazo renovavel
  (60 s padrao, 600 s maximo), uma sessao por vez, desligado no fim da sessao e auditado.
  Windows: janela preta em todas as telas com `WDA_EXCLUDEFROMCAPTURE` (o controlador
  continua vendo a tela); **validado** por teste com controle negativo (janela visivel na
  captura DXGI sem a exclusao, 0 px com ela). `--privacy-block-input` (`BlockInput`) exige
  agente elevado e **nao foi validado**. `--headless`: estado simulado, validado em E2E
- [ ] Modo privacidade no Linux (Wayland/X11): pendente (o host responde "nao suportado")
- [ ] Modo privacidade com janela real ponta a ponta: so o teste da janela + captura; E2E
  usa o modo headless para nao cobrir a tela de quem roda os testes
- [x] Gravacao local da sessao (backend): `--record` no controlador grava `.frec` com
  cabecalho (sessao, host, gravador, chave, inicio, versao), descricao de midia e quadros,
  cada registro encadeado por SHA-256 e selo Ed25519 da identidade do controlador no fim.
  Exige a permissao `record`; o host e avisado (`recording_notice`) e audita.
  `--verify-recording` detecta adulteracao/truncamento; `--export-h264` gera Annex B.
  Validado em unitarios e E2E
- [ ] Reproducao da gravacao no player da GUI; gravacao de audio
- [x] Wake-on-LAN (backend): agenda `wol.json` (`--wol-add/--wol-list`), envio local ou
  pelo agente da rede do alvo (`via`), permissao `wake` (fora de `full`), destino restrito
  a redes privadas/loopback/link-local/broadcast no host, auditado. Validado em E2E com
  receptor UDP local
- [ ] Wake-on-LAN em rede fisica (broadcast real acordando uma maquina): **nao validado**
- [ ] Impressao remota


## GUI - etapa 2

Etapa 1 entregue (ver `docs/gui.md`). Pendente:

- [x] Motor (`farol-gui::engine` + `state::Flow`) com privacidade, gravacao, chat,
      arquivos, monitores e Wake-on-LAN: comandos `Command`, eventos `EngineEvent` e
      estado aplicado na `Flow`; testes unitarios novos.
- [ ] Botoes de modo privacidade e gravacao na barra da sessao
- [ ] Player de gravacoes `.frec` com verificacao do selo
- [ ] Tela de Wake-on-LAN (agenda e envio)
- [ ] Chat, arquivos e quadro de avisos na GUI
- [ ] Clipboard com backend de licenca permitida (o `arboard` puxa BSL-1.0)
- [ ] Multi-monitor e entrada fora do monitor principal; injecao no Linux
- [ ] GUI executada no Linux (X11/Wayland): **so compilada nesta rodada**
- [ ] Acessibilidade (accesskit), medicao de FPS/CPU em release
