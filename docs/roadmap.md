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

- [ ] Transferencia de arquivos com retomada e hash (implementada; SHA-256 + chunks prontos, smoke E2E a fechar)
- [ ] Clipboard bidirecional
- [ ] Chat da sessao
- [ ] Sessao de audio

## Fase 4 - Acesso governado

- [ ] Acesso nao assistido com senha Argon2id
- [ ] TOTP
- [ ] Permissoes por sessao e lista de dispositivos permitidos
- [ ] Auditoria de conexoes e transferencias

## Fase 5 - Operacao

- [ ] Quadro de avisos assinado (implementado; Ed25519, smoke E2E a fechar)
- [ ] Atualizacao remota com manifesto assinado e rollback (implementado; anti-rollback SemVer verificado, smoke E2E a fechar)
- [ ] Instaladores MSI e pacotes deb/rpm
- [ ] Fallback WSS na 443

## Fase 6 - Refinamento

- [ ] Wayland via portal
- [ ] Modo privacidade
- [ ] Gravacao de sessao
- [ ] Impressao remota e Wake-on-LAN
