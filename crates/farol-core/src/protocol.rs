//! Mensagens de controle do protocolo.
//!
//! Fase 1: registro autenticado, solicitacao de sessao e relay de controle.
//! O formato e versionado pelo campo `protocol` do [`Envelope`] e pode mudar
//! antes da primeira versao estavel.

use serde::{Deserialize, Serialize};

use crate::PROTOCOL_VERSION;
use crate::crypto::{PublicKey, SIGNATURE_LEN, SignatureBytes};
use crate::error::{Error, Result};
use crate::ids::{DeviceId, SessionId};

/// Maior frame de controle aceito. Midia tem canal proprio.
pub const MAX_CONTROL_FRAME: usize = 64 * 1024;

/// Tempo padrao, em segundos, antes de o servidor considerar um registro morto.
pub const DEFAULT_REGISTRATION_TTL_SECS: u64 = 45;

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
        let bytes = match &self.message {
            // v3: relay em binario (payload ja cifrado vai cru, sem JSON)
            Message::Relay {
                session,
                from,
                seq,
                payload,
            } => crate::wire::encode_relay(self.protocol, session, from, *seq, payload),
            _ => serde_json::to_vec(self)?,
        };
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
        if crate::wire::is_binary_relay(bytes) {
            let r = crate::wire::decode_relay(bytes)?;
            return Ok(Self {
                protocol: r.protocol,
                message: Message::Relay {
                    session: r.session,
                    from: r.from,
                    seq: r.seq,
                    payload: r.payload,
                },
            });
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Mensagem trocada entre os componentes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum Message {
    /// Primeiro contato de um cliente/agente com o servidor de sinalizacao.
    Hello {
        /// ID que o dispositivo afirma ter. Deve bater com `public_key`.
        device: DeviceId,
        /// Chave publica de longa duracao.
        public_key: PublicKey,
        /// Nonce aleatorio do cliente.
        nonce: [u8; 32],
    },
    /// Resposta do servidor com desafio assinado.
    HelloAck {
        /// Chave publica Ed25519 do servidor.
        server_key: PublicKey,
        /// Nonce aleatorio do servidor.
        nonce: [u8; 32],
        /// Nonce do cliente, ecoado.
        echo: [u8; 32],
        /// Assinatura do servidor sobre [`hello_ack_signing_payload`].
        signature: SignatureBytes,
    },
    /// Prova do cliente: ele possui a chave privada do `device`.
    Authenticate {
        /// Dispositivo que esta se autenticando.
        device: DeviceId,
        /// Assinatura do cliente sobre [`auth_signing_payload`].
        signature: SignatureBytes,
    },
    /// Registro aceito pelo servidor.
    AuthOk {
        /// Segundos ate o registro expirar sem atividade.
        expires_in_secs: u64,
    },
    /// Controlador pede para alcancar outro dispositivo.
    Connect {
        /// Dispositivo de destino.
        target: DeviceId,
        /// Sessao pretendida.
        session: SessionId,
        /// O que o controlador quer poder fazer.
        permissions: Permissions,
        /// Chave publica efemera X25519 do controlador.
        #[serde(default)]
        ephemeral_key: [u8; 32],
        /// Chave publica ML-KEM-768 do controlador (pure-Rust `ml-kem`, FIPS 203).
        #[serde(default)]
        ml_kem_public_key: Vec<u8>,
        /// Candidatos de endereco UDP do controlador para tentativa direta.
        #[serde(default)]
        candidates: Vec<String>,
        /// Assinatura Ed25519 do controlador sobre
        /// [`session_offer_signing_payload`]. Obrigatoria na Fase 2.
        #[serde(default)]
        signature: SignatureBytes,
    },
    /// Servidor avisa ao host que ha um pedido de conexao.
    ConnectOffer {
        /// Sessao pretendida.
        session: SessionId,
        /// Quem pediu a conexao.
        from: DeviceId,
        /// Chave publica de quem pediu.
        from_key: PublicKey,
        /// Permissoes pedidas.
        permissions: Permissions,
        /// Chave publica efemera X25519 de quem pediu.
        #[serde(default)]
        ephemeral_key: [u8; 32],
        /// Chave publica ML-KEM-768 de quem pediu.
        #[serde(default)]
        peer_ml_kem_public_key: Vec<u8>,
        /// Assinatura Ed25519 do controlador (repassada pelo servidor) sobre
        /// [`session_offer_signing_payload`].
        #[serde(default)]
        signature: SignatureBytes,
    },
    /// Host aceita a sessao.
    ConnectAccept {
        /// Sessao aceita.
        session: SessionId,
        /// Chave publica efemera X25519 do host.
        #[serde(default)]
        ephemeral_key: [u8; 32],
        /// Ciphertext ML-KEM-768 para a chave publica do controlador.
        #[serde(default)]
        ml_kem_ciphertext: Vec<u8>,
        /// Candidatos de endereco UDP do host para tentativa direta.
        #[serde(default)]
        candidates: Vec<String>,
        /// Assinatura Ed25519 do host sobre
        /// [`session_accept_signing_payload`]. Obrigatoria na Fase 2.
        #[serde(default)]
        signature: SignatureBytes,
    },
    /// Host recusa a sessao.
    ConnectReject {
        /// Sessao recusada.
        session: SessionId,
        /// Motivo legivel por maquina.
        reason: RejectReason,
    },
    /// Servidor avisa que a sessao esta pronta para os dois lados.
    SessionReady {
        /// Sessao pronta.
        session: SessionId,
        /// Par remoto.
        peer: DeviceId,
        /// Chave publica do par remoto.
        peer_key: PublicKey,
        /// Papel deste lado na sessao.
        role: SessionRole,
        /// Endereco de relay a usar quando nao houver caminho direto.
        relay: Option<String>,
        /// Chave publica efemera X25519 do par remoto.
        #[serde(default)]
        peer_ephemeral_key: [u8; 32],
        /// Ciphertext ML-KEM-768 do handshake hibrido.
        #[serde(default)]
        peer_ml_kem_ciphertext: Vec<u8>,
        /// Candidatos de endereco UDP do par remoto para tentativa direta.
        #[serde(default)]
        peer_candidates: Vec<String>,
        /// Coordenacao de hole punching (porta UDP de encontro + token deste
        /// lado). Ausente em servidores antigos ou com encontro desligado.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        punch: Option<PunchOffer>,
        /// Assinatura Ed25519 do par remoto (host) sobre
        /// [`session_accept_signing_payload`], repassada pelo servidor.
        #[serde(default)]
        signature: SignatureBytes,
    },
    /// Frame repassado pelo relay. O servidor nao decifra `payload`.
    Relay {
        /// Sessao a que o frame pertence.
        session: SessionId,
        /// Quem enviou.
        from: DeviceId,
        /// Contador monotono por remetente, para depuracao e perda.
        seq: u64,
        /// Conteudo opaco, ja criptografado ponta a ponta.
        payload: Vec<u8>,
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
        code: ErrorCode,
        /// Texto para diagnostico, nunca para o usuario final.
        message: String,
    },
}

/// Papel de um participante na sessao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SessionRole {
    /// Quem pediu o controle.
    Controller,
    /// Quem hospeda a sessao.
    Host,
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
    /// Ativar o modo privacidade no host (Fase 6). Sensivel: fora de `full`.
    #[serde(default)]
    pub privacy: bool,
    /// Gravar a sessao localmente no controlador (Fase 6). Fora de `full`.
    #[serde(default)]
    pub record: bool,
    /// Pedir ao host um magic packet Wake-on-LAN na rede dele (Fase 6). Fora de `full`.
    #[serde(default)]
    pub wake: bool,
}

impl Permissions {
    /// So observacao.
    pub const VIEW_ONLY: Self = Self {
        view: true,
        input: false,
        clipboard: false,
        files: false,
        chat: true,
        privacy: false,
        record: false,
        wake: false,
    };

    /// Todas as permissoes de controle interativo.
    pub const FULL: Self = Self {
        view: true,
        input: true,
        clipboard: true,
        files: true,
        chat: true,
        privacy: false,
        record: false,
        wake: false,
    };

    /// Tudo, inclusive as permissoes sensiveis da Fase 6.
    pub const ALL: Self = Self {
        view: true,
        input: true,
        clipboard: true,
        files: true,
        chat: true,
        privacy: true,
        record: true,
        wake: true,
    };
}

/// Dados para o hole punching coordenado pelo servidor (Fase 7).
///
/// O par envia `FPH1 || sessao || token` da mesma porta UDP que anunciou como
/// candidata para `porta` no IP do servidor; o servidor responde com o
/// endereco publico observado de cada lado. O token so trafega dentro do
/// QUIC autenticado e identifica o papel (controlador ou host).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PunchOffer {
    /// Porta UDP do ponto de encontro no servidor.
    pub port: u16,
    /// Token aleatorio de 16 bytes deste lado.
    pub token: [u8; 16],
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
    /// Pedido expirou antes de resposta.
    Timeout,
    /// Dispositivo bloqueado temporariamente por falhas de autenticacao (Fase 4).
    Locked,
}

/// Codigos estaveis de erro de protocolo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "u16", into = "u16")]
pub struct ErrorCode(pub u16);

impl ErrorCode {
    /// Versao de protocolo incompativel.
    pub const VERSION: Self = Self(1);
    /// Assinatura ou prova invalida.
    pub const BAD_SIGNATURE: Self = Self(2);
    /// Nao autenticado ou sem permissao.
    pub const UNAUTHORIZED: Self = Self(3);
    /// Dispositivo ou sessao desconhecida.
    pub const NOT_FOUND: Self = Self(4);
    /// Alvo ocupado.
    pub const BUSY: Self = Self(5);
    /// Limite de taxa, tamanho ou recursos.
    pub const LIMIT: Self = Self(6);
    /// Falha interna.
    pub const INTERNAL: Self = Self(7);
    /// Mensagem malformada.
    pub const MALFORMED: Self = Self(8);
}

impl From<u16> for ErrorCode {
    fn from(value: u16) -> Self {
        Self(value)
    }
}

impl From<ErrorCode> for u16 {
    fn from(value: ErrorCode) -> Self {
        value.0
    }
}

/// Bytes assinados pelo servidor no `HelloAck`.
///
/// Formato: `"farol-hello-v1"` || protocol(u16 BE) || nonce_c || nonce_s ||
/// device_id(16) || public_key(32).
pub fn hello_ack_signing_payload(
    protocol: u16,
    client_nonce: &[u8; 32],
    server_nonce: &[u8; 32],
    device: DeviceId,
    public_key: &PublicKey,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(15 + 2 + 32 + 32 + 16 + 32);
    payload.extend_from_slice(b"farol-hello-v1\0");
    payload.extend_from_slice(&protocol.to_be_bytes());
    payload.extend_from_slice(client_nonce);
    payload.extend_from_slice(server_nonce);
    payload.extend_from_slice(device.as_bytes());
    payload.extend_from_slice(&public_key.to_bytes());
    payload
}

/// Bytes assinados pelo cliente no `Authenticate`.
///
/// Formato: `"farol-auth-v1"` || protocol(u16 BE) || nonce_s || nonce_c ||
/// device_id(16) || server_key(32).
pub fn auth_signing_payload(
    protocol: u16,
    server_nonce: &[u8; 32],
    client_nonce: &[u8; 32],
    device: DeviceId,
    server_key: &PublicKey,
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(14 + 2 + 32 + 32 + 16 + 32);
    payload.extend_from_slice(b"farol-auth-v1\0");
    payload.extend_from_slice(&protocol.to_be_bytes());
    payload.extend_from_slice(server_nonce);
    payload.extend_from_slice(client_nonce);
    payload.extend_from_slice(device.as_bytes());
    payload.extend_from_slice(&server_key.to_bytes());
    payload
}

/// Acrescenta um campo com prefixo de tamanho (u32 BE) ao transcript.
///
/// O prefixo de tamanho evita ambiguidade de serializacao: nenhuma
/// concatenacao de valores diferentes produz os mesmos bytes.
fn push_field(out: &mut Vec<u8>, field: &[u8]) {
    out.extend_from_slice(&(field.len() as u32).to_be_bytes());
    out.extend_from_slice(field);
}

/// Bytes assinados pelo controlador na oferta de sessao (`Connect`).
///
/// Formato: `"farol-session-offer-v1\0"` || protocol(u16 BE) ||
/// sessao(16) || id_iniciador(16) || chave_iniciador(32) ||
/// id_destino(16) || eph_iniciador(32) || ml_kem_publico_iniciador.
///
/// O papel do assinante (iniciador/controlador) e fixo pelo domain separator e
/// pela ordem dos campos; o ID do host de destino entra, para um servidor nao
/// reaproveitar a oferta contra outro dispositivo.
pub fn session_offer_signing_payload(
    protocol: u16,
    session: SessionId,
    initiator: DeviceId,
    initiator_key: &PublicKey,
    target: DeviceId,
    initiator_ephemeral: &[u8; 32],
    initiator_ml_kem_public: &[u8],
) -> Vec<u8> {
    let mut payload = Vec::with_capacity(24 + 2 + 16 + 16 + 32 + 16 + 32 + 4 + 1184);
    payload.extend_from_slice(b"farol-session-offer-v1\0");
    payload.extend_from_slice(&protocol.to_be_bytes());
    push_field(&mut payload, session.as_bytes());
    push_field(&mut payload, initiator.as_bytes());
    push_field(&mut payload, &initiator_key.to_bytes());
    push_field(&mut payload, target.as_bytes());
    push_field(&mut payload, initiator_ephemeral);
    push_field(&mut payload, initiator_ml_kem_public);
    payload
}

/// Bytes assinados pelo host no aceite da sessao (`ConnectAccept`).
///
/// Formato: `"farol-session-accept-v1\0"` || protocol(u16 BE) || sessao ||
/// id/chave/eph/ml_kem_publico do iniciador || id/chave/eph/ciphertext
/// ML-KEM do respondedor. Cobre o transcript completo das duas partes, com o
/// papel fixado pela posicao (iniciador antes, respondedor depois).
#[allow(clippy::too_many_arguments)]
pub fn session_accept_signing_payload(
    protocol: u16,
    session: SessionId,
    initiator: DeviceId,
    initiator_key: &PublicKey,
    initiator_ephemeral: &[u8; 32],
    initiator_ml_kem_public: &[u8],
    responder: DeviceId,
    responder_key: &PublicKey,
    responder_ephemeral: &[u8; 32],
    responder_ml_kem_ciphertext: &[u8],
) -> Vec<u8> {
    let mut payload =
        Vec::with_capacity(24 + 2 + 16 + 16 + 32 + 32 + 4 + 1184 + 16 + 32 + 32 + 4 + 1088);
    payload.extend_from_slice(b"farol-session-accept-v1\0");
    payload.extend_from_slice(&protocol.to_be_bytes());
    push_field(&mut payload, session.as_bytes());
    push_field(&mut payload, initiator.as_bytes());
    push_field(&mut payload, &initiator_key.to_bytes());
    push_field(&mut payload, initiator_ephemeral);
    push_field(&mut payload, initiator_ml_kem_public);
    push_field(&mut payload, responder.as_bytes());
    push_field(&mut payload, &responder_key.to_bytes());
    push_field(&mut payload, responder_ephemeral);
    push_field(&mut payload, responder_ml_kem_ciphertext);
    payload
}

/// Confere a oferta assinada pelo controlador.
///
/// Rejeita ID que nao deriva da chave publica apresentada, assinatura
/// ausente/invalida e qualquer adulteracao dos campos assinados.
#[allow(clippy::too_many_arguments)]
pub fn verify_session_offer(
    protocol: u16,
    session: SessionId,
    initiator: DeviceId,
    initiator_key: &PublicKey,
    target: DeviceId,
    initiator_ephemeral: &[u8; 32],
    initiator_ml_kem_public: &[u8],
    signature: &SignatureBytes,
) -> crate::error::Result<()> {
    if initiator_key.device_id() != initiator {
        return Err(crate::error::Error::BadSignature);
    }
    let payload = session_offer_signing_payload(
        protocol,
        session,
        initiator,
        initiator_key,
        target,
        initiator_ephemeral,
        initiator_ml_kem_public,
    );
    initiator_key.verify(&payload, &signature.to_signature())
}

/// Confere o aceite assinado pelo host.
///
/// Verifica as duas identidades contra suas chaves publicas e a assinatura do
/// transcript completo antes de a chave de sessao ser usada.
#[allow(clippy::too_many_arguments)]
pub fn verify_session_accept(
    protocol: u16,
    session: SessionId,
    initiator: DeviceId,
    initiator_key: &PublicKey,
    initiator_ephemeral: &[u8; 32],
    initiator_ml_kem_public: &[u8],
    responder: DeviceId,
    responder_key: &PublicKey,
    responder_ephemeral: &[u8; 32],
    responder_ml_kem_ciphertext: &[u8],
    signature: &SignatureBytes,
) -> crate::error::Result<()> {
    if initiator_key.device_id() != initiator || responder_key.device_id() != responder {
        return Err(crate::error::Error::BadSignature);
    }
    let payload = session_accept_signing_payload(
        protocol,
        session,
        initiator,
        initiator_key,
        initiator_ephemeral,
        initiator_ml_kem_public,
        responder,
        responder_key,
        responder_ephemeral,
        responder_ml_kem_ciphertext,
    );
    responder_key.verify(&payload, &signature.to_signature())
}

/// Verifica se a assinatura tem o tamanho esperado.
pub fn signature_len_ok(signature: &SignatureBytes) -> bool {
    signature.as_bytes().len() == SIGNATURE_LEN
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::Identity;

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
            ephemeral_key: [1u8; 32],
            ml_kem_public_key: vec![],
            candidates: vec!["127.0.0.1:50000".into()],
            signature: SignatureBytes::default(),
        };
        let envelope = Envelope::new(message.clone());
        let bytes = envelope.encode().expect("codifica");
        assert_eq!(
            Envelope::decode(&bytes).expect("decodifica").message,
            message
        );
    }

    #[test]
    fn hello_ack_assinatura_verifica() {
        let server = Identity::generate();
        let client = Identity::generate();
        let client_nonce = [1u8; 32];
        let server_nonce = [2u8; 32];
        let device = client.public_key().device_id();
        let payload = hello_ack_signing_payload(
            PROTOCOL_VERSION,
            &client_nonce,
            &server_nonce,
            device,
            &client.public_key(),
        );
        let signature = server.sign_bytes(&payload);
        let envelope = Envelope::new(Message::HelloAck {
            server_key: server.public_key(),
            nonce: server_nonce,
            echo: client_nonce,
            signature,
        });
        let bytes = envelope.encode().expect("codifica");
        let decoded = Envelope::decode(&bytes).expect("decodifica");
        match decoded.message {
            Message::HelloAck {
                server_key,
                nonce,
                echo,
                signature,
            } => {
                let check = hello_ack_signing_payload(
                    PROTOCOL_VERSION,
                    &echo,
                    &nonce,
                    device,
                    &client.public_key(),
                );
                server_key
                    .verify(&check, &signature.to_signature())
                    .expect("assinatura valida");
            }
            _ => panic!("mensagem errada"),
        }
    }

    #[test]
    fn auth_payload_e_assinavel() {
        let server = Identity::generate();
        let client = Identity::generate();
        let client_nonce = [3u8; 32];
        let server_nonce = [4u8; 32];
        let device = client.public_key().device_id();
        let payload = auth_signing_payload(
            PROTOCOL_VERSION,
            &server_nonce,
            &client_nonce,
            device,
            &server.public_key(),
        );
        let signature = client.sign_bytes(&payload);
        client
            .public_key()
            .verify(&payload, &signature.to_signature())
            .expect("assinatura valida");
    }

    #[test]
    fn connect_offer_e_session_ready_ida_e_volta() {
        let from = Identity::generate();
        let peer = Identity::generate();
        let session = uuid::Uuid::new_v4();

        let offer = Envelope::new(Message::ConnectOffer {
            session,
            from: from.public_key().device_id(),
            from_key: from.public_key(),
            permissions: Permissions::FULL,
            ephemeral_key: [2u8; 32],
            peer_ml_kem_public_key: vec![],
            signature: SignatureBytes::default(),
        });
        let decoded = Envelope::decode(&offer.encode().expect("codifica")).expect("decodifica");
        assert_eq!(offer.message, decoded.message);

        let ready = Envelope::new(Message::SessionReady {
            session,
            peer: peer.public_key().device_id(),
            peer_key: peer.public_key(),
            role: SessionRole::Controller,
            relay: Some("127.0.0.1:47800".into()),
            peer_ephemeral_key: [3u8; 32],
            peer_ml_kem_ciphertext: vec![],
            peer_candidates: vec!["127.0.0.1:50001".into()],
            punch: Some(PunchOffer {
                port: 47801,
                token: [9u8; 16],
            }),
            signature: SignatureBytes::default(),
        });
        let decoded = Envelope::decode(&ready.encode().expect("codifica")).expect("decodifica");
        assert_eq!(ready.message, decoded.message);
    }

    #[test]
    fn transcript_da_oferta_assina_e_rejeita_adulteracao() {
        let ctrl = Identity::generate();
        let host = Identity::generate();
        let session = uuid::Uuid::new_v4();
        let payload = session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            host.public_key().device_id(),
            &[7u8; 32],
            &[9u8; 1184],
        );
        let signature = ctrl.sign_bytes(&payload);
        ctrl.public_key()
            .verify(&payload, &signature.to_signature())
            .expect("assinatura valida");
        // Trocar a chave efemera em transito muda o transcript.
        let tampered = session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            host.public_key().device_id(),
            &[8u8; 32],
            &[9u8; 1184],
        );
        assert_ne!(payload, tampered);
        assert!(
            ctrl.public_key()
                .verify(&tampered, &signature.to_signature())
                .is_err()
        );
        // Trocar o host de destino tambem invalida.
        let other = Identity::generate();
        let retargeted = session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            other.public_key().device_id(),
            &[7u8; 32],
            &[9u8; 1184],
        );
        assert!(
            ctrl.public_key()
                .verify(&retargeted, &signature.to_signature())
                .is_err()
        );
    }

    #[test]
    fn transcript_do_aceite_cobre_as_duas_partes_e_as_chaves() {
        let ctrl = Identity::generate();
        let host = Identity::generate();
        let session = uuid::Uuid::new_v4();
        let base = session_accept_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            &[1u8; 32],
            &[2u8; 1184],
            host.public_key().device_id(),
            &host.public_key(),
            &[3u8; 32],
            &[4u8; 1088],
        );
        let signature = host.sign_bytes(&base);
        host.public_key()
            .verify(&base, &signature.to_signature())
            .expect("assinatura valida");
        // Ciphertext ML-KEM adulterado em transito invalida a assinatura.
        let tampered = session_accept_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            &[1u8; 32],
            &[2u8; 1184],
            host.public_key().device_id(),
            &host.public_key(),
            &[3u8; 32],
            &[5u8; 1088],
        );
        assert!(
            host.public_key()
                .verify(&tampered, &signature.to_signature())
                .is_err()
        );
        // Ofertas e aceites usam domain separators diferentes.
        let offer = session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl.public_key().device_id(),
            &ctrl.public_key(),
            host.public_key().device_id(),
            &[1u8; 32],
            &[2u8; 1184],
        );
        assert_ne!(base, offer);
    }

    #[test]
    fn verificacao_do_handshake_rejeita_servidor_adulterando() {
        let ctrl = Identity::generate();
        let host = Identity::generate();
        let attacker = Identity::generate();
        let session = uuid::Uuid::new_v4();
        let ctrl_id = ctrl.public_key().device_id();
        let host_id = host.public_key().device_id();
        let ctrl_eph = [1u8; 32];
        let ctrl_mlkem = vec![2u8; 1184];
        let host_eph = [3u8; 32];
        let host_ct = vec![4u8; 1088];

        // Oferta valida.
        let offer_sig = ctrl.sign_bytes(&session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl_id,
            &ctrl.public_key(),
            host_id,
            &ctrl_eph,
            &ctrl_mlkem,
        ));
        verify_session_offer(
            PROTOCOL_VERSION,
            session,
            ctrl_id,
            &ctrl.public_key(),
            host_id,
            &ctrl_eph,
            &ctrl_mlkem,
            &offer_sig,
        )
        .expect("oferta valida");

        // Servidor troca a chave efemera do controlador em transito.
        assert!(
            verify_session_offer(
                PROTOCOL_VERSION,
                session,
                ctrl_id,
                &ctrl.public_key(),
                host_id,
                &[9u8; 32],
                &ctrl_mlkem,
                &offer_sig,
            )
            .is_err()
        );
        // Servidor troca a chave ML-KEM publica.
        assert!(
            verify_session_offer(
                PROTOCOL_VERSION,
                session,
                ctrl_id,
                &ctrl.public_key(),
                host_id,
                &ctrl_eph,
                &vec![9u8; 1184],
                &offer_sig,
            )
            .is_err()
        );
        // ID que nao deriva da chave publica apresentada.
        assert!(
            verify_session_offer(
                PROTOCOL_VERSION,
                session,
                DeviceId::random(),
                &ctrl.public_key(),
                host_id,
                &ctrl_eph,
                &ctrl_mlkem,
                &offer_sig,
            )
            .is_err()
        );
        // Assinatura de outra identidade.
        let forged = attacker.sign_bytes(&session_offer_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl_id,
            &ctrl.public_key(),
            host_id,
            &ctrl_eph,
            &ctrl_mlkem,
        ));
        assert!(
            verify_session_offer(
                PROTOCOL_VERSION,
                session,
                ctrl_id,
                &ctrl.public_key(),
                host_id,
                &ctrl_eph,
                &ctrl_mlkem,
                &forged,
            )
            .is_err()
        );

        // Aceite valido assinado pelo host.
        let accept_sig = host.sign_bytes(&session_accept_signing_payload(
            PROTOCOL_VERSION,
            session,
            ctrl_id,
            &ctrl.public_key(),
            &ctrl_eph,
            &ctrl_mlkem,
            host_id,
            &host.public_key(),
            &host_eph,
            &host_ct,
        ));
        verify_session_accept(
            PROTOCOL_VERSION,
            session,
            ctrl_id,
            &ctrl.public_key(),
            &ctrl_eph,
            &ctrl_mlkem,
            host_id,
            &host.public_key(),
            &host_eph,
            &host_ct,
            &accept_sig,
        )
        .expect("aceite valido");
        // Servidor troca o ciphertext ML-KEM no SessionReady.
        assert!(
            verify_session_accept(
                PROTOCOL_VERSION,
                session,
                ctrl_id,
                &ctrl.public_key(),
                &ctrl_eph,
                &ctrl_mlkem,
                host_id,
                &host.public_key(),
                &host_eph,
                &vec![8u8; 1088],
                &accept_sig,
            )
            .is_err()
        );
        // Servidor apresenta outra chave/ID de host.
        assert!(
            verify_session_accept(
                PROTOCOL_VERSION,
                session,
                ctrl_id,
                &ctrl.public_key(),
                &ctrl_eph,
                &ctrl_mlkem,
                attacker.public_key().device_id(),
                &attacker.public_key(),
                &host_eph,
                &host_ct,
                &accept_sig,
            )
            .is_err()
        );
    }

    #[test]
    fn relay_frame_ida_e_volta() {
        let envelope = Envelope::new(Message::Relay {
            session: uuid::Uuid::new_v4(),
            from: DeviceId::random(),
            seq: 42,
            payload: vec![1, 2, 3, 4],
        });
        let bytes = envelope.encode().expect("codifica");
        let decoded = Envelope::decode(&bytes).expect("decodifica");
        assert_eq!(envelope, decoded);
    }

    #[test]
    fn error_code_estavel() {
        let err = Envelope::new(Message::Error {
            code: ErrorCode::UNAUTHORIZED,
            message: "nao".into(),
        });
        let value: serde_json::Value =
            serde_json::from_slice(&err.encode().expect("codifica")).expect("json");
        assert_eq!(value["message"]["code"], 3);
    }
}
