# Politica de seguranca

## Versoes com suporte

O projeto esta em alfa. Apenas o ultimo commit de `main` recebe correcoes.

## Como reportar

Nao abra issue publica para falha de seguranca.

1. Use o recurso **Report a vulnerability** na aba Security do repositorio
   (GitHub Security Advisories), que e privado.
2. Se nao for possivel, envie um e-mail para o mantenedor listado em
   `Cargo.toml` com o assunto `[farol] vulnerabilidade`.

Inclua: versao ou commit, sistema operacional, passos para reproduzir, impacto
e, se houver, prova de conceito.

## O que esperar

- Confirmacao de recebimento em ate 72 horas.
- Avaliacao e plano de correcao em ate 14 dias.
- Correcao e divulgacao coordenada em ate 90 dias, com credito ao relator se
  desejar.

## Escopo

Falhas de criptografia, autenticacao, autorizacao, isolamento de sessao,
execucao remota de codigo, vazamento de arquivos fora da sessao e quebra da
cadeia de atualizacao sao prioridade maxima.

Relatos de engenharia social, negacao de servico trivial em servidor mal
dimensionado e falta de recurso sem impacto de seguranca nao sao tratados como
vulnerabilidade.
