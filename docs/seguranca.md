# Seguranca

## Modelo de ameaca

| Ativo | Ameaca | Contramedida |
|---|---|---|
| Conteudo da sessao | bisbilhoteiro na rede, relay malicioso | E2E com chaves efemeras; relay so encaminha |
| Servidor de sinalizacao | servidor falso / MITM no QUIC | TLS do QUIC verificado (CA + nome); HelloAck assinado + TOFU |
| Caminho direto P2P | par falso, MITM, reflexo/replay de sondas | sondas seladas com chave da sessao, cert efemero fixado, vinculo por exportador TLS |
| Identidade do dispositivo | servidor de sinalizacao comprometido | ID derivado da chave; oferta e aceite assinados (Ed25519) sobre o transcript completo |
| Frames de sessao | replay/duplicata no relay | janela antirreplay por direcao e sessao, avancada so apos o AEAD autenticar |
| Transferencia de arquivo | oferta/ blocos abusivos | teto de tamanho, transferencias simultaneas e blocos; recusa explicita |
| Credencial de acesso | forca bruta, vazamento de disco | Argon2id, TOTP, segredo protegido pelo SO |
| Atualizacao | pacote trocado, downgrade | assinatura Ed25519, versao minima, rollback |
| Host | sessao nao autorizada | pareamento explicito, lista de permitidos, 2FA |
| Tela local do host | pessoa ao lado ve dados durante a sessao | modo privacidade (permissao `privacy`, prazo, auditado) |
| Gravacao da sessao | gravacao oculta; arquivo adulterado | permissao `record`, aviso ao host + auditoria; cadeia SHA-256 + selo Ed25519 |
| Rede do host | agente usado para enviar UDP arbitrario | permissao `wake`, so magic packet e so para destinos de rede local |

Fora de escopo por enquanto: atacante com controle total do sistema operacional
do host, e coerção fisica do usuario.

## Hierarquia de chaves

1. **Identidade do dispositivo** — Ed25519, longa duracao, so assina.
2. **Chave efemera de sessao** — X25519 (+ ML-KEM-768), por conexao.
3. **Chave de atualizacao** — Ed25519, offline, usada so para assinar releases.

Separar as tres significa que comprometer o servidor nao forja pacotes de
atualizacao nem decifra sessoes passadas.

## Armazenamento local

- Semente Ed25519: `identity.key`. No Unix, 32 bytes com permissao `0600`. No Windows, a
  semente e selada com DPAPI no escopo do usuario atual (prefixo `FAROLDP1`); arquivos
  antigos em claro continuam aceitos e sao migrados na primeira leitura. **Implementado e
  testado; no Windows o arquivo nao contem a semente em claro.**
- Senha de acesso nao assistido: Argon2id (m=19 MiB, t=2, p=1) com sal aleatorio de 16 bytes,
  formato PHC; so `argon2id` e aceito. **Implementado e testado.**
- Segredo TOTP (RFC 6238): comparacao em tempo constante, tolerancia de +-1 janela.
  **Implementado e testado.**
- Cofre de credenciais (`farol-vault`): o hash Argon2id e o segredo TOTP do agente ficam no
  cofre do SO, nao em argumento/variavel de ambiente:
  - Windows: DPAPI (`CryptProtectData`, escopo do usuario do agente, sem UI) com entropia
    adicional por nome; blob em `<data-dir>/vault/<nome>.dpapi`. Blob adulterado, trocado
    de nome ou de outro usuario e recusado. **Implementado e testado (unitario + E2E).**
  - Linux: Secret Service (GNOME Keyring/KWallet via D-Bus, transporte cifrado DH), itens
    com `application=farol`, `instance=<id do data-dir>`. **Implementado; so compilado,
    sem validacao em execucao.**
  - `--vault file`: fallback **sem cifra** (arquivo 0600) para CI/headless, so quando pedido
    explicitamente; o modo `auto` nunca cai para ele.
  - Cofre pedido com `--vault` e indisponivel: o agente falha fechado. Sem `--vault`, cofre
    nativo indisponivel gera aviso e o agente segue sem senha/TOTP (exige `--accept-all`).
  - Administracao: `--vault-set-password` (senha lida da entrada padrao, minimo 8
    caracteres), `--vault-new-totp` (segredo exibido uma unica vez), `--vault-status` (so
    presenca, nunca valores), `--vault-clear`. Copias em memoria sao zeradas (`zeroize`).
  - `--password-hash`/`--totp-secret` (e `FAROL_PASSWORD_HASH`/`FAROL_TOTP_SECRET`) seguem
    aceitos para desenvolvimento e tem precedencia; o agente avisa para usar o cofre.
- Credenciais do controlador (`AccessAuth`) viajam so dentro do tunel E2E; o servidor de
  sinalizacao nunca ve senha nem codigo. Antes de autenticar, toda mensagem da sessao e
  descartada e auditada.

## Sessao (fases 2 e 3)

- O controlador assina a oferta (`Connect` -> `ConnectOffer`) cobrindo protocolo, sessao,
  ID/chave, efemera X25519 e chave publica ML-KEM do iniciador e o ID do host alvo. O host
  rejeita ID que nao deriva da chave, assinatura invalida e destino diferente do proprio.
- O host assina o aceite (`ConnectAccept`/`SessionReady`) cobrindo as duas identidades,
  papeis, sessao, ambas as chaves X25519 e o ciphertext ML-KEM. O controlador verifica antes
  de derivar a chave de sessao. Um servidor de sinalizacao malicioso nao consegue trocar
  chaves efemeras nem reapresentar a oferta a outro dispositivo.
- Frames de sessao: janela antirreplay de 1024 sequencias por direcao e por sessao. Duplicata
  e sequencia fora da janela sao recusadas; o estado so avanca depois de o AEAD autenticar,
  entao um frame adulterado nao consome a sequencia legitima.
- Arquivos recebidos: oferta limitada a 64 MiB, no maximo 8 transferencias simultaneas por
  receptor, no maximo 8192 blocos e nunca mais bytes que o tamanho declarado (blocos
  sobrepostos nao inflam a memoria). Oferta/bloco recusado gera `FileReject` e auditoria
  (`file_rejected`), em vez de prender o controlador ate o timeout.

## Operacao (Fase 5)

- Chave do mantenedor separada de servidor/agente/cliente; `farol-publish new-key`
  nao sobrescreve chave existente (0600 no Unix). So a chave publica vai aos clientes.
- O agente apenas repassa avisos/manifesto ja assinados; quem verifica e o cliente.
- Atualizacao nunca e executada automaticamente: o pacote so e gravado depois de
  assinatura, anti-rollback, versao minima e SHA-256 conferidos.
- WSS na 443: o TLS externo serve para atravessar firewall/proxy; o QUIC interno
  (com seu proprio TLS verificado, ver abaixo) segue de ponta a ponta ate o
  servidor e o conteudo da sessao continua cifrado E2E; o operador do WSS ve so
  datagramas QUIC cifrados.
- Porta 443 no Linux exige `CAP_NET_BIND_SERVICE` (ou proxy reverso).
- TLS do WSS pode ser verificado (`--wss-ca` + `--wss-name`) com certificado real no
  servidor (`--wss-cert/--wss-key`); detalhes em `docs/operacao.md`.
- Download de atualizacao: HTTPS por padrao (raizes do SO ou CA fixa), `http://` so com
  opt-in, limite de tamanho; o SHA-256 assinado decide a integridade.
- Aplicacao (`farol-update apply`): reverifica assinatura/hash, faz backup, testa o binario
  novo e reverte sozinha se o teste falhar. O novo arquivo vai para um temporario com
  `sync_all` e so entao e publicado por rename; uma troca interrompida (alvo ausente,
  `.old` presente) e desfeita na proxima chamada. O teste de saude executa o binario **ja
  verificado**, so quando o administrador pede `apply`. A maior versao aplicada vira piso
  persistente do anti-rollback; `rollback` local nao baixa esse piso.
- Servidor de sinalizacao: registro sem atividade por 45 s e removido (a conexao ociosa e
  fechada) e sessoes sem relay por 10 min sao descartadas. Agentes e clientes enviam `Ping`
  a cada 15 s (`farol_net::keepalive`), entao um host ocioso continua disponivel sem manter
  trafego de sessao.

## TLS do QUIC (Fase 7)

- Servidor: `--quic-cert/--quic-key` (PEM); sem eles reaproveita `--wss-cert/--wss-key`;
  sem nenhum, certificado autoassinado so para desenvolvimento.
- Cliente/agente validam cadeia + nome: `--quic-ca` (CA propria) ou raizes do sistema;
  nome = `--quic-name` ou o IP de `--server` (SAN IP). TLS 1.3 apenas.
  CA errada, nome divergente ou autoassinado sem `--insecure` sao recusados no handshake.
- `--insecure` permanece como modo **explicito** de desenvolvimento/TOFU legado (o
  agente/cliente avisa "INSEGURO" na partida); a identidade do servidor entao depende
  so do HelloAck assinado + TOFU.
- **Implementado e testado** (unitario `farol-net` + E2E `tests/fase7_tls_p2p.rs`).

## Caminho direto P2P (Fase 7)

- Ponto de encontro UDP so responde a token de sessao valido (16 bytes aleatorios por
  papel, entregue pelo QUIC autenticado); resposta pequena, sem amplificacao para
  desconhecidos; entradas expiram em 120 s.
- Sondas e confirmacoes sao seladas com chave P2P derivada da chave E2E (nonce
  aleatorio, direcao no AAD). A sonda P2P antiga, que reusava o nonce 0 da cifra da
  sessao nas duas mensagens, foi removida.
- QUIC direto: certificado efemero do host fixado por SHA-256 (enviado selado) e
  assinatura do handshake TLS 1.3 conferida; o controlador prova a chave E2E selando o
  exportador TLS da conexao, entao um MITM nao consegue repassar. O host so aceita
  envelopes `relay` da propria sessao pelo caminho direto.
- Conteudo continua cifrado E2E como no relay; o caminho direto expoe o IP publico de
  cada lado ao outro (como em qualquer P2P). `--no-p2p` (cliente/agente) e
  `--no-punch` (servidor) desligam.
- Limite: um atacante no caminho que copie o token pode atrapalhar o encontro (cai no
  relay), mas nao estabelece sessao. Validado so em loopback; NAT real nao validado.

## Midia (Fase 8)

- Video so sai depois do acesso concedido: `quality_config` exige a permissao `view`
  e passa pelo mesmo portao de autenticacao (senha/TOTP) das demais mensagens.
- Cada fragmento de video e cifrado com a chave da sessao (X25519 + ML-KEM-768) como
  qualquer mensagem; servidor e relay veem so tamanho e ritmo. No protocolo v3 o
  fragmento e o envelope `relay` sao binarios; o servidor le so o cabecalho do relay
  (sessao, origem, seq) e o leitor recusa formato, tipo ou codec desconhecido e campos
  truncados ou inconsistentes (total de fragmentos, tamanho maximo de 64 MiB). O tamanho dos quadros
  H.264 vaza atividade na tela (quanto mudou), como em todo codec com taxa variavel.
- O decoder H.264 (OpenH264, C) processa bitstream vindo do par. So roda no
  controlador, depois do handshake autenticado; o SHA-256 de cada quadro e conferido
  antes do decode e o tamanho e limitado pelo fragmentador. Mantenha o crate
  atualizado (`cargo deny check` verifica avisos de seguranca).
- `--headless` nunca injeta entrada no desktop real (antes injetava no Windows).
- `--openh264-lib` so carrega binarios cujo SHA-256 esta na lista do crate `openh264`.

## Privacidade, gravacao e Wake-on-LAN (Fase 6, backend)

- Permissoes `privacy`, `record` e `wake` ficam **fora** de `full`: o administrador do
  host precisa lista-las no `--grant` (ou usar `all`). Sem elas, `permission_denied`
  auditado. Cada uso gera `privacy_changed`, `recording_changed` ou `wake_requested` na
  trilha encadeada.
- Modo privacidade (Windows): janela preta sempre no topo, transparente a cliques, em
  todas as telas, marcada com `WDA_EXCLUDEFROMCAPTURE`. Se o sistema nao aceita a
  exclusao (Windows anterior ao 10 2004) a janela nao e mostrada e o pedido volta
  recusado, para nao cegar o controlador. Prazo obrigatorio (60 s padrao, 600 s max,
  renovavel): se o controlador cair, a tela volta sozinha; tambem desliga ao encerrar a
  sessao. Uma sessao por vez.
  - Limites: nao e controle contra o usuario local (ele pode encerrar o agente, usar
    Ctrl+Alt+Del ou outra sessao); outras ferramentas de captura do host tambem deixam de
    ver a janela, mas veem a tela por baixo; `BlockInput` (`--privacy-block-input`) so
    funciona com o agente elevado, e o Windows sempre o libera com Ctrl+Alt+Del. Linux:
    nao suportado ainda (o host responde com o motivo).
- Gravacao: feita no **controlador** (o conteudo ja chegou a ele); o host nao consegue
  impedir tecnicamente que o controlador copie a tela, mas a permissao `record` + aviso
  tornam a gravacao do cliente oficial declarada e auditada. O arquivo `.frec` encadeia
  cada registro por SHA-256 e e selado com a identidade Ed25519 do controlador; alteracao,
  remocao, reordenacao ou dado apos o selo sao detectados; gravacao interrompida aparece
  sem selo. O arquivo **nao e cifrado**: guarde-o como dado sensivel (LGPD: base legal,
  retencao e acesso restrito; prefira disco cifrado). O selo prova quem gravou, nao que o
  conteudo veio do host (o host nao assina quadros).
- Wake-on-LAN: o host so envia o magic packet de 102 bytes e so para IPv4 privado,
  loopback, link-local ou broadcast (nao vira refletor UDP para a internet); MAC nulo,
  broadcast e multicast recusados. SecureOn (senha na placa) e suportado na biblioteca,
  mas nao exposto na CLI. A agenda `wol.json` do controlador guarda nomes, MACs e IDs de
  agentes (nao secretos, mas dados de inventario).

## Acesso governado (Fase 4)

- Allowlist de dispositivos no host (`--allow-device`): fora dela, `ConnectReject Unauthorized`.
- Permissoes efetivas = pedido do controlador ∩ teto do host (`--grant`); acao fora do teto
  gera `PermissionDenied` e registro de auditoria.
- Bloqueio da sessao apos `--max-auth-attempts` falhas (padrao 3).
- Bloqueio temporario por dispositivo entre sessoes: cada falha de autenticacao (senha/TOTP)
  soma no contador do dispositivo, persistido em `<data-dir>/lockouts.json` (gravacao
  atomica). Ao atingir `--lockout-threshold` (padrao 5; 0 desliga) o dispositivo fica
  bloqueado por `--lockout-secs` (300 s), dobrando a cada novo bloqueio ate
  `--lockout-max-secs` (3600 s); falhas antigas expiram apos 24 h. Reconectar ou reiniciar o
  agente nao zera o contador. Dispositivo bloqueado recebe `ConnectReject Locked` (auditado)
  e uma sessao aberta antes do bloqueio e encerrada no `AccessAuth`. Sucesso zera o
  registro do dispositivo. Evento `device_locked` vai para a auditoria. O agente recusa
  iniciar com `lockouts.json` corrompido. **Implementado e testado (unitario + E2E).**
- Limite: o bloqueio e por ID de dispositivo; um atacante que gera identidades novas so e
  contido pela allowlist (`--allow-device`), que deve ser usada em acesso nao assistido.
- Auditoria em `<data-dir>/audit.jsonl` (ou `--audit-log`): JSON Lines, cada registro encadeado
  ao anterior por SHA-256; edicao, remocao ou reordenacao e detectada e o agente nao inicia
  com trilha adulterada. Senhas e codigos nunca sao gravados.
- Limite: a cadeia detecta adulteracao, mas quem controla o disco pode apagar o arquivo inteiro;
  envio da trilha para coletor externo e pendente.
- Aceite visual no host (`farol-gui consent`, GUI etapa 1):
  - Usado sem `--headless`, sem `--accept-all` e sem senha.
  - Mostra o ID, a impressao digital e as permissoes pedidas, destacando `privacy`, `record` e `wake`.
  - Padrao seguro: Esc, fechar, prazo (`--consent-timeout-secs`, 5-25 s), programa ausente ou sem desktop sao todos **recusa**. Enter nao aceita.
  - Resultado auditado (`consent_prompt`).
  - O gancho de teste `FAROL_GUI_TEST_CONSENT` so vale em build de depuracao.
- GUI do controlador: senha e TOTP nao vao para `gui-recents.json` e sao apagados do formulario ao conectar.

## Atualizacao

1. Cliente baixa `manifest.json` e o pacote.
2. Confere SHA-256 do pacote contra o manifesto.
3. Confere a assinatura Ed25519 do manifesto com a chave publica embutida.
4. Recusa versao menor que a instalada, salvo flag explicita de rollback.
5. Aplica em diretorio novo e troca de forma atomica; guarda a versao anterior.

Sem os passos 2 e 3, um servidor comprometido vira execucao remota de codigo.

A verificacao do anti-rollback por SemVer esta entregue e validada em unidade;
o smoke E2E de atualizacao (manifesto + pacote + downgrade) continua pendente.

Sessao E2E entregue com chaves efemeras X25519 + ML-KEM-768 (crate puro Rust
`ml-kem`) e assinatura Ed25519 nos payloads; frame maximo de controle de 64 KiB
com fragmentacao (`VideoChunk`/`FileChunk`) validado por teste.

## Divulgacao responsavel

Ver [SECURITY.md](../SECURITY.md). Prazo de resposta: 72 horas para confirmar,
90 dias para correcao antes de publicacao.

## Boas praticas para quem opera

- Servidor proprio com TLS valido e relay so quando necessario.
- 2FA obrigatorio em acesso nao assistido.
- Atualizacoes aplicadas em janela curta; nunca desligar a verificacao de
  assinatura "para facilitar".
- Logs de conexao retidos e revisados.
