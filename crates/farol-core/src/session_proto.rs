//! Protocolo interno de sessao, trafegado dentro de frames `Relay` cifrados ponta a ponta.
//!
//! Cobre video/entrada (Fase 2), colaboracao (Fase 3: arquivos, clipboard, chat)
//! e operacao (Fase 5: quadro de avisos assinado e manifesto de atualizacao).

use serde::{Deserialize, Serialize};

use crate::crypto::SignatureBytes;
use crate::error::Result;

/// Codec de video negociado na sessao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    /// Quadro bruto BGRA (fallback / teste).
    RawBgra,
    /// VP9 por software (MIT/BSD).
    Vp9,
    /// H.264 por hardware do sistema.
    H264,
}

/// Informacoes de um monitor disponivel no host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitorInfo {
    /// Identificador do monitor.
    pub id: u32,
    /// Nome legivel.
    pub name: String,
    /// Largura em pixels.
    pub width: u32,
    /// Altura em pixels.
    pub height: u32,
    /// Se e o monitor principal.
    pub primary: bool,
}

/// Botao do mouse.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MouseButton {
    /// Botao esquerdo.
    Left,
    /// Botao direito.
    Right,
    /// Botao do meio.
    Middle,
}

/// Evento de entrada enviado pelo controlador ao host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InputKind {
    /// Movimento absoluto do cursor no monitor alvo.
    MouseMove {
        /// Coordenada X.
        x: i32,
        /// Coordenada Y.
        y: i32,
        /// Monitor de referencia.
        monitor_id: u32,
    },
    /// Clique ou soltura de botao do mouse.
    MouseButton {
        /// Botao.
        button: MouseButton,
        /// `true` para pressionado, `false` para solto.
        pressed: bool,
    },
    /// Rolagem do mouse.
    MouseWheel {
        /// Delta horizontal.
        delta_x: i32,
        /// Delta vertical.
        delta_y: i32,
    },
    /// Tecla pressionada ou solta.
    Key {
        /// Codigo de tecla independente de plataforma.
        code: u32,
        /// `true` para pressionada, `false` para solta.
        pressed: bool,
    },
}

/// Aviso assinado para o quadro de avisos (Fase 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNotice {
    /// Identificador unico do aviso.
    pub id: String,
    /// Titulo curto.
    pub title: String,
    /// Corpo em texto simples.
    pub body: String,
    /// Timestamp Unix em segundos.
    pub published_at: u64,
    /// Assinatura Ed25519 do emissor sobre `id || title || body || published_at`.
    pub signature: SignatureBytes,
}

/// Manifesto de atualizacao remota assinado (Fase 5).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateManifest {
    /// Versao alvo (SemVer).
    pub version: String,
    /// Versao minima permitida (protecao contra rollback).
    pub min_version: String,
    /// Hash SHA-256 do binario/pacote.
    pub sha256: [u8; 32],
    /// URL de download.
    pub url: String,
    /// Assinatura Ed25519 do mantenedor.
    pub signature: SignatureBytes,
}

/// Mensagens trocadas dentro do tunel E2E da sessao.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionMessage {
    /// Lista de monitores do host.
    MonitorList {
        /// Monitores disponiveis.
        monitors: Vec<MonitorInfo>,
    },
    /// Ajuste de qualidade pedido pelo controlador.
    QualityConfig {
        /// FPS maximo desejado.
        max_fps: u8,
        /// Taxa alvo em kbps.
        bitrate_kbps: u32,
        /// Codec preferido.
        codec: VideoCodec,
    },
    /// Quadro de video capturado pelo host.
    VideoFrame {
        /// Monitor de origem.
        monitor_id: u32,
        /// Largura em pixels.
        width: u32,
        /// Altura em pixels.
        height: u32,
        /// Codec usado.
        codec: VideoCodec,
        /// Se e keyframe.
        keyframe: bool,
        /// Dados do quadro.
        data: Vec<u8>,
    },
    /// Evento de entrada (mouse/teclado).
    InputEvent {
        /// Evento.
        event: InputKind,
    },
    /// Mensagem de chat da sessao (Fase 3).
    ChatMessage {
        /// Nome ou ID curto do remetente.
        sender: String,
        /// Texto da mensagem.
        text: String,
        /// Timestamp Unix em milissegundos.
        timestamp_ms: u64,
    },
    /// Atualizacao de clipboard (Fase 3).
    ClipboardUpdate {
        /// Conteudo textual.
        text: String,
    },
    /// Oferta de transferencia de arquivo (Fase 3).
    FileOffer {
        /// ID da transferencia.
        transfer_id: u64,
        /// Nome do arquivo.
        name: String,
        /// Tamanho total em bytes.
        size: u64,
        /// Hash SHA-256 esperado.
        sha256: [u8; 32],
    },
    /// Bloco de arquivo (Fase 3).
    FileChunk {
        /// ID da transferencia.
        transfer_id: u64,
        /// Deslocamento em bytes (permite retomada).
        offset: u64,
        /// Dados do bloco.
        data: Vec<u8>,
    },
    /// Confirmacao de recebimento ate `offset` (Fase 3).
    FileAck {
        /// ID da transferencia.
        transfer_id: u64,
        /// Proximo offset esperado.
        offset: u64,
    },
    /// Quadro de avisos assinado (Fase 5).
    NoticeBoard {
        /// Avisos publicados.
        notices: Vec<SignedNotice>,
    },
    /// Manifesto de atualizacao remota (Fase 5).
    UpdateAvailable {
        /// Manifesto assinado.
        manifest: UpdateManifest,
    },
}

impl SessionMessage {
    /// Serializa a mensagem de sessao em JSON para cifragem E2E.
    pub fn encode(&self) -> Result<Vec<u8>> {
        Ok(serde_json::to_vec(self)?)
    }

    /// Desserializa a mensagem de sessao a partir de bytes decifrados.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        Ok(serde_json::from_slice(bytes)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn video_e_input_ida_e_volta() {
        let frame = SessionMessage::VideoFrame {
            monitor_id: 0,
            width: 1920,
            height: 1080,
            codec: VideoCodec::Vp9,
            keyframe: true,
            data: vec![1, 2, 3, 4],
        };
        let decoded = SessionMessage::decode(&frame.encode().unwrap()).unwrap();
        assert_eq!(frame, decoded);

        let input = SessionMessage::InputEvent {
            event: InputKind::MouseMove {
                x: 500,
                y: 300,
                monitor_id: 0,
            },
        };
        let decoded_in = SessionMessage::decode(&input.encode().unwrap()).unwrap();
        assert_eq!(input, decoded_in);
    }

    #[test]
    fn chat_e_arquivo_ida_e_volta() {
        let chat = SessionMessage::ChatMessage {
            sender: "regis".into(),
            text: "ola".into(),
            timestamp_ms: 1_700_000_000_000,
        };
        assert_eq!(
            SessionMessage::decode(&chat.encode().unwrap()).unwrap(),
            chat
        );

        let offer = SessionMessage::FileOffer {
            transfer_id: 42,
            name: "relatorio.pdf".into(),
            size: 1024,
            sha256: [9u8; 32],
        };
        assert_eq!(
            SessionMessage::decode(&offer.encode().unwrap()).unwrap(),
            offer
        );
    }
}
