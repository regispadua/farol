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
- [~] Hole punching e relay quando o caminho direto falha (relay ok, hole punching pendente)
- [x] Troca de chaves hibrida X25519 + ML-KEM-768 (implementada + teste unitario)
- [x] Teste de integracao: dois processos, uma sessao de controle

## Fase 2 - Tela e entrada

- [ ] Captura Windows (DXGI) e Linux (XShm, depois PipeWire)
- [ ] Injecao de entrada Windows/Linux
- [ ] Codec VP9 por software e H.264 por hardware
- [ ] Janela do controlador com ajuste de qualidade
- [ ] Multi-monitor

## Fase 3 - Colaboracao

- [x] Transferencia de arquivos com retomada e hash (implementada; SHA-256 + chunks + smoke E2E ok)
- [ ] Clipboard bidirecional
- [ ] Chat da sessao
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
- [ ] Selar hash/segredo TOTP no SO (DPAPI / Secret Service); hoje vem de argumento/variavel de ambiente
- [ ] Prompt de aceite na tela do host (GUI) e politicas por dispositivo
- [ ] Rate limit/bloqueio por dispositivo entre sessoes (hoje o bloqueio e por sessao)

## Fase 5 - Operacao

- [ ] Quadro de avisos assinado (implementado; Ed25519, smoke E2E pendente)
- [ ] Atualizacao remota com manifesto assinado e rollback (implementado; anti-rollback SemVer verificado, smoke E2E pendente)
- [ ] Instaladores MSI e pacotes deb/rpm
- [ ] Fallback WSS na 443

## Fase 6 - Refinamento

- [ ] Wayland via portal
- [ ] Modo privacidade
- [ ] Gravacao de sessao
- [ ] Impressao remota e Wake-on-LAN
