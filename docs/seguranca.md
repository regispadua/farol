# Seguranca

## Modelo de ameaca

| Ativo | Ameaca | Contramedida |
|---|---|---|
| Conteudo da sessao | bisbilhoteiro na rede, relay malicioso | E2E com chaves efemeras; relay so encaminha |
| Identidade do dispositivo | servidor de sinalizacao comprometido | ID derivado da chave; assinatura no handshake |
| Credencial de acesso | forca bruta, vazamento de disco | Argon2id, TOTP, segredo protegido pelo SO |
| Atualizacao | pacote trocado, downgrade | assinatura Ed25519, versao minima, rollback |
| Host | sessao nao autorizada | pareamento explicito, lista de permitidos, 2FA |

Fora de escopo por enquanto: atacante com controle total do sistema operacional
do host, e coerção fisica do usuario.

## Hierarquia de chaves

1. **Identidade do dispositivo** — Ed25519, longa duracao, so assina.
2. **Chave efemera de sessao** — X25519 (+ ML-KEM-768), por conexao.
3. **Chave de atualizacao** — Ed25519, offline, usada so para assinar releases.

Separar as tres significa que comprometer o servidor nao forja pacotes de
atualizacao nem decifra sessoes passadas.

## Armazenamento local

- Semente Ed25519: `identity.key`, 32 bytes, permissao `0600` no Unix.
- Windows: DPAPI (fase 4).
- Senha de acesso nao assistido: Argon2id com sal por dispositivo.
- Segredo TOTP: selado pelo SO, nunca em texto claro no banco do servidor.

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
