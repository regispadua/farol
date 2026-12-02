//! Mensagens de controle do protocolo.
//!
//! Rascunho da fase 0. O formato e versionado pelo campo `protocol` do
//! [`Envelope`] e pode mudar antes da primeira versao estavel.

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::crypto::PublicKey;
use crate::error::{Error, Result};
use crate::ids::{DeviceId, SessionId};

/// Maior frame de controle aceito. Midia tem canal proprio.
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;

/// Envelope de toda mensagem de controle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    /// Versao do protocolo do remetente.
    pub protocol: u16,
    /// Corpo da mensagem.
    pub message: Message,
}

impl Envelope {
    /// Monta um envelope com a versao desta compilacao.
    pub fn new(message: Message) -> Self {
        Self {
            protocol: PROTOCOL_VERSION,
            message,
        }
    }

    /// Confere se o par fala uma versao que sabemos tratar.
    pub fn validate(&self) -> Result<()> {
        if self.protocol == PROTOCOL_VERSION {
            Ok(())
        } else {
            Err(Error::ProtocolVersion {
                received: self.protocol,
                supported: PROTOCOL_VERSION,
            })
        }
    }

    /// Serializa para envio.
    pub fn encode(&self) -> Result<Vec<u8>> {
        let bytes = serde_json::to_vec(self)?;
        if bytes.len() > MAX_CONTROL_FRAME {
            return Err(Error::Malformed("frame de controle grande demais".into()));
        }
        Ok(bytes)
    }

    /// Le um frame recebido.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > MAX_CONTROL_FRAME {
            return Err(Error::Malformed("frame de controle grande demais".into()));
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Mensagem trocada entre os componentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Message {
    /// Primeiro contato de um cliente com o servidor de sinalizacao.
    Hello {
        /// ID que o dispositivo quer usar.
        device: DeviceId,
        /// Chave publica de longa duracao.
        public_key: PublicKey,
        /// Nonce do handshake.
        nonce: [u8; 32],
    },
    /// Resposta assinada do servidor, provando posse da chave.
    HelloAck {
        /// Nonce do servidor.
        nonce: [u8; 32],
        /// Nonce do cliente, repetido.
        echo: [u8; 32],
        /// Assinatura do material do handshake.
        signature: Vec<u8>,
    },
    /// Cliente pede para alcancar outro dispositivo.
    Connect {
        /// Dispositivo de destino.
        target: DeviceId,
        /// Sessao pretendida.
        session: SessionId,
        /// O que o controlador quer poder fazer.
        permissions: Permissions,
    },
    /// Destino aceitou; informa como chegar ate ele.
    ConnectAccepted {
        /// Sessao aceita.
        session: SessionId,
        /// Quem aceitou.
        peer: DeviceId,
        /// Endereco de relay, quando nao houver caminho direto.
        relay: Option<String>,
    },
    /// Destino recusou.
    ConnectRejected {
        /// Sessao recusada.
        session: SessionId,
        /// Motivo legivel por maquina.
        reason: RejectReason,
    },
    /// Verificacao de vida.
    Ping {
        /// Nonce devolvido no pong.
        nonce: u64,
    },
    /// Resposta de vida.
    Pong {
        /// Nonce recebido.
        nonce: u64,
    },
    /// Encerramento educado.
    Bye {
        /// Sessao encerrada.
        session: SessionId,
        /// Motivo legivel.
        reason: String,
    },
    /// Falha de protocolo.
    Error {
        /// Codigo estavel.
        code: u16,
        /// Texto para diagnostico, nunca para o usuario final.
        message: String,
    },
}

/// Permissoes pedidas pelo controlador e concedidas pelo host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct Permissions {
    /// Ver a tela.
    pub view: bool,
    /// Mover mouse e teclar.
    pub input: bool,
    /// Compartilhar area de transferencia.
    pub clipboard: bool,
    /// Enviar e receber arquivos.
    pub files: bool,
    /// Conversar no chat da sessao.
    pub chat: bool,
}

impl Permissions {
    /// So observacao.
    pub const VIEW_ONLY: Self = Self {
        view: true,
        input: false,
        clipboard: false,
        files: false,
        chat: true,
    };
}

/// Motivo de recusa de uma conexao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RejectReason {
    /// Dispositivo ocupado em outra sessao.
    Busy,
    /// O usuario do host recusou.
    Denied,
    /// ID desconhecido ou expirado.
    UnknownDevice,
    /// Sem permissao para este par.
    Unauthorized,
    /// Versao de protocolo incompativel.
    Version,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelope_ida_e_volta() {
        let envelope = Envelope::new(Message::Ping { nonce: 7 });
        let bytes = envelope.encode().expect("codifica");
        let decoded = Envelope::decode(&bytes).expect("decodifica");
        assert_eq!(envelope, decoded);
    }

    #[test]
    fn envelope_recusa_versao_diferente() {
        let mut envelope = Envelope::new(Message::Pong { nonce: 1 });
        envelope.protocol += 1;
        assert!(envelope.validate().is_err());
    }

    #[test]
    fn recusa_frame_grande_demais() {
        let bytes = vec![b'{'; MAX_CONTROL_FRAME + 1];
        assert!(Envelope::decode(&bytes).is_err());
    }

    #[test]
    fn connect_sobrevive_ao_json() {
        let message = Message::Connect {
            target: DeviceId::random(),
            session: uuid::Uuid::new_v4(),
            permissions: Permissions::VIEW_ONLY,
        };
        let envelope = Envelope::new(message.clone());
        let bytes = envelope.encode().expect("codifica");
        assert_eq!(
            Envelope::decode(&bytes).expect("decodifica").message,
            message
        );
    }
}
