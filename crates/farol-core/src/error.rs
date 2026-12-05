//! Erros compartilhados do nucleo.

use thiserror::Error;

/// Erro do nucleo do Farol.
#[derive(Debug, Error)]
pub enum Error {
    /// Bytes que nao formam uma mensagem valida.
    #[error("mensagem malformada: {0}")]
    Malformed(String),

    /// O par falou uma versao de protocolo que nao sabemos tratar.
    #[error("versao de protocolo incompativel: recebida {received}, suportada {supported}")]
    ProtocolVersion {
        /// Versao informada pelo par.
        received: u16,
        /// Versao desta compilacao.
        supported: u16,
    },

    /// A assinatura nao confere com a chave e a mensagem.
    #[error("assinatura invalida")]
    BadSignature,

    /// Chave publica ou privada com formato invalido.
    #[error("chave invalida")]
    InvalidKey,

    /// Frame recusado pela janela antirreplay (duplicado ou antigo demais).
    #[error("frame rejeitado: replay ou fora da janela")]
    Replay,

    /// Identificador com formato invalido.
    #[error("identificador invalido: {0}")]
    InvalidId(String),

    /// Atualizacao recusada: rollback, versao invalida ou pacote adulterado (Fase 5).
    #[error("atualizacao recusada: {0}")]
    UpdateRejected(String),

    /// Aviso recusado por data invalida (Fase 5).
    #[error("aviso recusado: {0}")]
    NoticeRejected(String),

    /// Acesso negado pela politica do host (Fase 4).
    #[error("acesso negado: {0}")]
    AccessDenied(String),

    /// Falha ao serializar ou desserializar.
    #[error("erro de codificacao: {0}")]
    Codec(#[from] serde_json::Error),
}

/// Resultado com o erro do nucleo.
pub type Result<T> = std::result::Result<T, Error>;
