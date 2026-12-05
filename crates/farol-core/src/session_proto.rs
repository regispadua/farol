//! Protocolo interno de sessao, trafegado dentro de frames `Relay` cifrados ponta a ponta.
//!
//! Cobre video/entrada (Fase 2), colaboracao (Fase 3: arquivos, clipboard, chat)
//! e operacao (Fase 5: quadro de avisos assinado e manifesto de atualizacao).

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::crypto::SignatureBytes;
use crate::error::Result;

/// Bytes de dados por `FileChunk`/`AudioChunk` (herdado do v2).
pub const CHUNK_DATA_MAX: usize = 4096;

/// Bytes de dados por `VideoChunk` no formato binario v3: cabecalho de midia
/// (74) + tag da cifra (16) + relay binario (46) + dados cabem em 64 KiB.
pub const VIDEO_CHUNK_MAX: usize = 60 * 1024;

/// Maior quadro de video aceito na remontagem (protege a memoria do receptor).
pub const MAX_VIDEO_FRAME: u64 = 64 * 1024 * 1024;

/// Codec de video negociado na sessao.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum VideoCodec {
    /// Quadro bruto BGRA (fallback / teste).
    #[default]
    RawBgra,
    /// VP9 (reservado: libvpx ainda nao integrado; pedir VP9 cai para H.264).
    Vp9,
    /// H.264 (OpenH264 por software, crate `farol-codec`).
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
    /// Posicao X na area de trabalho do host (pixels fisicos).
    #[serde(default)]
    pub x: i32,
    /// Posicao Y na area de trabalho do host (pixels fisicos).
    #[serde(default)]
    pub y: i32,
}

/// Arquivo oferecido pela pasta compartilhada do host (`--share-dir`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedFile {
    /// Nome (sem diretorio).
    pub name: String,
    /// Tamanho em bytes.
    pub size: u64,
}

/// Maior arquivo que o host envia da pasta compartilhada.
pub const SHARED_FILE_MAX: u64 = 64 * 1024 * 1024;
/// Maximo de entradas listadas da pasta compartilhada.
pub const SHARED_LIST_MAX: usize = 500;
/// Transferencias de arquivo simultaneas aceitas por um receptor.
///
/// Cada receptor pode reservar ate `SHARED_FILE_MAX`; o limite evita que uma
/// sessao abra ofertas sem fim e esgote a memoria do host.
pub const MAX_ACTIVE_FILE_TRANSFERS: usize = 8;
/// Maximo de blocos guardados por transferencia (anti-explosao de mapa).
pub const MAX_FILE_PARTS: usize = 8192;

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

fn default_frames() -> u32 {
    1
}

/// Validade padrao do modo privacidade (s).
pub const PRIVACY_LEASE_DEFAULT: u32 = 60;
/// Validade maxima do modo privacidade (s).
pub const PRIVACY_LEASE_MAX: u32 = 600;

fn default_privacy_lease() -> u32 {
    PRIVACY_LEASE_DEFAULT
}

/// Mensagens trocadas dentro do tunel E2E da sessao.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum SessionMessage {
    /// Lista de monitores do host. O controlador manda a lista vazia para
    /// pedir; o host responde com os monitores (e reenvia ao iniciar o video).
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
        /// Quadros a enviar (0 = continuo ate o fim da sessao ou novo
        /// `QualityConfig`). Ausente = 1 (compativel com clientes antigos).
        #[serde(default = "default_frames")]
        frames: u32,
        /// Monitor a capturar (`MonitorInfo::id`); ausente = padrao do host.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        monitor: Option<u32>,
    },
    /// Resposta do host ao `QualityConfig`: o que esta sendo de fato usado.
    MediaInfo {
        /// Backend e saida de captura (ex.: `DXGI Desktop Duplication, monitor 0`).
        capture: String,
        /// Backends tentados antes e por que falharam.
        #[serde(default)]
        capture_notes: Vec<String>,
        /// Encoder em uso (codec e origem da biblioteca).
        encoder: String,
        /// Codec dos quadros que seguem.
        codec: VideoCodec,
        /// Motivo, quando o codec difere do pedido.
        #[serde(default)]
        fallback: Option<String>,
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
    /// Quadro de video fragmentado para respeitar `MAX_CONTROL_FRAME`.
    VideoChunk {
        /// ID unico do quadro por remetente/monitor.
        frame_id: u64,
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
        /// Indice zero-based deste fragmento.
        index: u32,
        /// Total de fragmentos.
        total: u32,
        /// Tamanho total em bytes antes da fragmentacao.
        total_len: u64,
        /// SHA-256 do quadro completo.
        sha256: [u8; 32],
        /// Dados deste fragmento (`data.len() <= VIDEO_CHUNK_MAX`).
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
    /// Bloco de audio da sessao (Fase 3).
    AudioChunk {
        /// ID do stream de audio.
        stream_id: u64,
        /// Deslocamento em bytes (permite retomada).
        offset: u64,
        /// Dados do bloco (`data.len() <= CHUNK_DATA_MAX`).
        data: Vec<u8>,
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
    /// Oferta recusada pelos limites do receptor (tamanho, transferencias
    /// simultaneas, blocos ou duplicata). O controlador nao deve enviar blocos.
    FileReject {
        /// ID da transferencia recusada.
        transfer_id: u64,
        /// Motivo legivel da recusa.
        reason: String,
    },
    /// Controlador pede a lista da pasta compartilhada do host (exige `files`).
    FileListRequest,
    /// Resposta: arquivos disponiveis (vazio + `detail` quando nao ha pasta).
    FileList {
        /// Arquivos.
        files: Vec<SharedFile>,
        /// Observacao legivel.
        #[serde(default)]
        detail: String,
    },
    /// Controlador pede um arquivo da lista; o host responde com
    /// `FileOffer` + `FileChunk` (o controlador confirma com `FileAck`) ou
    /// `FileList` com o motivo da recusa.
    FileRequest {
        /// Nome exatamente como listado.
        name: String,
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
    /// Credenciais de acesso nao assistido (Fase 4). Viaja so dentro do
    /// tunel E2E: o servidor de sinalizacao nunca ve senha nem TOTP.
    AccessAuth {
        /// Senha de acesso nao assistido.
        #[serde(default)]
        password: Option<String>,
        /// Codigo TOTP atual.
        #[serde(default)]
        totp: Option<String>,
    },
    /// Resposta do host a [`SessionMessage::AccessAuth`] (Fase 4).
    AccessResult {
        /// Se o acesso foi concedido.
        granted: bool,
        /// Permissoes efetivas da sessao.
        permissions: crate::protocol::Permissions,
        /// Motivo legivel quando recusado.
        #[serde(default)]
        reason: String,
    },
    /// Liga/desliga o modo privacidade no host (Fase 6, exige `privacy`).
    PrivacyMode {
        /// Ligar (true) ou desligar.
        enabled: bool,
        /// Validade em segundos (renovavel); o host limita a `PRIVACY_LEASE_MAX`.
        #[serde(default = "default_privacy_lease")]
        lease_secs: u32,
    },
    /// Estado do modo privacidade aplicado pelo host.
    PrivacyStatus {
        /// Ativo?
        enabled: bool,
        /// Tela local coberta, sem aparecer na captura remota.
        screen_hidden: bool,
        /// Teclado/mouse locais bloqueados.
        input_blocked: bool,
        /// Segundos ate expirar (0 = inativo).
        expires_in_secs: u32,
        /// Detalhe legivel (backend, limites, recusa).
        detail: String,
    },
    /// Controlador avisa inicio/fim de gravacao local (Fase 6, exige `record`).
    RecordingNotice {
        /// Gravando?
        active: bool,
    },
    /// Host registrou o aviso de gravacao.
    RecordingAck {
        /// Estado registrado.
        active: bool,
    },
    /// Pede ao host um magic packet Wake-on-LAN (Fase 6, exige `wake`).
    WakeOnLan {
        /// MAC alvo (`AA:BB:CC:DD:EE:FF`).
        mac: String,
        /// Destino UDP `ip:porta` (padrao `255.255.255.255:9`); so redes privadas.
        #[serde(default)]
        target: Option<String>,
    },
    /// Resultado do Wake-on-LAN.
    WakeResult {
        /// Enviado?
        sent: bool,
        /// Detalhe.
        detail: String,
    },
    /// O host bloqueou uma acao por permissao ou autenticacao (Fase 4).
    PermissionDenied {
        /// Acao bloqueada.
        action: crate::access::Action,
    },
}

impl SessionMessage {
    /// Serializa para cifragem E2E: midia em binario (`wire`), o resto em JSON.
    pub fn encode(&self) -> Result<Vec<u8>> {
        if let Some(bytes) = crate::wire::encode_media(self) {
            return Ok(bytes);
        }
        Ok(serde_json::to_vec(self)?)
    }

    /// Desserializa a mensagem de sessao a partir de bytes decifrados.
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if crate::wire::is_binary_media(bytes) {
            return crate::wire::decode_media(bytes);
        }
        Ok(serde_json::from_slice(bytes)?)
    }
}

/// Fragmenta um `VideoFrame` em `VideoChunk`s com SHA-256 e `total_len`.
pub fn fragment_video_frame(
    frame_id: u64,
    monitor_id: u32,
    width: u32,
    height: u32,
    codec: VideoCodec,
    keyframe: bool,
    data: &[u8],
) -> Vec<SessionMessage> {
    let sha256 = sha256_bytes(data);
    let total_len = data.len() as u64;
    let total = data.len().div_ceil(VIDEO_CHUNK_MAX).max(1) as u32;
    let mut out = Vec::with_capacity(total as usize);
    for index in 0..total {
        let start = (index as usize) * VIDEO_CHUNK_MAX;
        let end = (start + VIDEO_CHUNK_MAX).min(data.len());
        out.push(SessionMessage::VideoChunk {
            frame_id,
            monitor_id,
            width,
            height,
            codec,
            keyframe,
            index,
            total,
            total_len,
            sha256,
            data: data[start..end].to_vec(),
        });
    }
    out
}

/// Remonta `VideoChunk`s e verifica SHA-256 + `total_len`.
#[derive(Default)]
pub struct VideoChunkAssembler {
    frame_id: Option<u64>,
    monitor_id: u32,
    width: u32,
    height: u32,
    codec: VideoCodec,
    keyframe: bool,
    total: u32,
    total_len: u64,
    sha256: [u8; 32],
    parts: Vec<Option<Vec<u8>>>,
}

impl VideoChunkAssembler {
    /// Adiciona um fragmento; retorna `VideoFrame` completo quando valido.
    pub fn push(&mut self, chunk: SessionMessage) -> Option<SessionMessage> {
        let SessionMessage::VideoChunk {
            frame_id,
            monitor_id,
            width,
            height,
            codec,
            keyframe,
            index,
            total,
            total_len,
            sha256,
            data,
        } = chunk
        else {
            return None;
        };
        if total == 0
            || total_len > MAX_VIDEO_FRAME
            || u64::from(total) != total_len.div_ceil(VIDEO_CHUNK_MAX as u64).max(1)
            || data.len() > VIDEO_CHUNK_MAX
            || index >= total
        {
            return None;
        }
        if self.frame_id != Some(frame_id)
            || self.total != total
            || self.total_len != total_len
            || self.sha256 != sha256
        {
            self.frame_id = Some(frame_id);
            self.monitor_id = monitor_id;
            self.width = width;
            self.height = height;
            self.codec = codec;
            self.keyframe = keyframe;
            self.total = total;
            self.total_len = total_len;
            self.sha256 = sha256;
            self.parts = vec![None; total as usize];
        }
        self.parts[index as usize] = Some(data);
        if self.parts.iter().all(|p| p.is_some()) {
            let mut full = Vec::new();
            for part in self.parts.iter().flatten() {
                full.extend_from_slice(part);
            }
            if full.len() as u64 == total_len && sha256_bytes(&full) == sha256 {
                return Some(SessionMessage::VideoFrame {
                    monitor_id,
                    width,
                    height,
                    codec,
                    keyframe,
                    data: full,
                });
            }
        }
        None
    }
}

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(data);
    let d = h.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&d);
    out
}

/// Reassembly de `FileChunk` com `offset`, `size`, `FileOffer.sha256`.
#[derive(Debug, Clone)]
pub struct FileReceiver {
    /// ID da transferencia.
    pub transfer_id: u64,
    /// Nome do arquivo (sanitizar antes de gravar).
    pub name: String,
    /// Tamanho total esperado.
    pub size: u64,
    /// SHA-256 esperado do arquivo completo.
    pub sha256: [u8; 32],
    parts: std::collections::BTreeMap<u64, Vec<u8>>,
    contiguous: u64,
    /// Bytes aceitos no mapa (nunca passa de `size`).
    stored: u64,
}

impl FileReceiver {
    /// Cria receptor a partir de `FileOffer`.
    pub fn new(transfer_id: u64, name: String, size: u64, sha256: [u8; 32]) -> Self {
        Self {
            transfer_id,
            name,
            size,
            sha256,
            parts: std::collections::BTreeMap::new(),
            contiguous: 0,
            stored: 0,
        }
    }

    /// A oferta cabe nos limites do receptor? (tamanho positivo e teto).
    ///
    /// O receptor nao decide sozinho quantas transferencias simultaneas aceita:
    /// isso exige o estado da sessao (ver [`MAX_ACTIVE_FILE_TRANSFERS`]).
    pub fn accepts_offer(size: u64) -> bool {
        size > 0 && size <= SHARED_FILE_MAX
    }

    /// Adiciona chunk; `data.len() <= CHUNK_DATA_MAX`. Retorna `FileAck` offset.
    ///
    /// Recusa bloco vazio, fora do tamanho, duplicado, que estoure o numero de
    /// blocos ([`MAX_FILE_PARTS`]) ou que faca o total aceito passar de `size`
    /// (blocos sobrepostos nao podem inflar a memoria).
    pub fn push_chunk(&mut self, offset: u64, data: Vec<u8>) -> Option<u64> {
        if data.is_empty() || data.len() > CHUNK_DATA_MAX {
            return None;
        }
        let end = offset.checked_add(data.len() as u64)?;
        if end > self.size {
            return None;
        }
        if self.parts.contains_key(&offset) {
            return None;
        }
        if self.parts.len() >= MAX_FILE_PARTS {
            return None;
        }
        if self.stored + data.len() as u64 > self.size {
            return None;
        }
        self.stored += data.len() as u64;
        self.parts.insert(offset, data);
        self.advance();
        Some(self.contiguous)
    }

    /// Avanca o offset contiguo (caso comum: bloco que comeca exatamente nele,
    /// sem varrer o mapa inteiro a cada bloco).
    fn advance(&mut self) {
        loop {
            if let Some(d) = self.parts.get(&self.contiguous) {
                if d.is_empty() {
                    break;
                }
                self.contiguous += d.len() as u64;
                continue;
            }
            // blocos sobrepostos ou desalinhados: varredura completa
            let end = self
                .parts
                .range(..self.contiguous)
                .map(|(&o, d)| o + d.len() as u64)
                .max()
                .unwrap_or(0);
            if end > self.contiguous {
                self.contiguous = end;
            } else {
                break;
            }
        }
    }

    /// Proximo offset contiguo esperado.
    pub fn next_offset(&self) -> u64 {
        self.contiguous
    }

    /// Todos os bytes chegaram (falta conferir o SHA-256 com [`Self::finish`])?
    pub fn complete(&self) -> bool {
        self.contiguous >= self.size
    }

    /// Reassembla arquivo, verifica `size` + SHA-256 contiguo.
    pub fn finish(&self) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        let mut expected = 0u64;
        for (&off, data) in &self.parts {
            if off != expected {
                return None;
            }
            out.extend_from_slice(data);
            expected += data.len() as u64;
        }
        if out.len() as u64 == self.size
            && expected == self.size
            && sha256_bytes(&out) == self.sha256
        {
            Some(out)
        } else {
            None
        }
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

    #[test]
    fn arquivo_fora_de_ordem_remonta_e_confere_hash() {
        let data: Vec<u8> = (0..10_000u32).map(|i| (i % 251) as u8).collect();
        let mut r = FileReceiver::new(1, "x".into(), data.len() as u64, sha256_bytes(&data));
        let chunks: Vec<_> = data.chunks(CHUNK_DATA_MAX).enumerate().collect();
        // ultimo, primeiro, meio
        assert_eq!(r.push_chunk(8192, chunks[2].1.to_vec()), Some(0));
        assert_eq!(r.push_chunk(0, chunks[0].1.to_vec()), Some(4096));
        assert!(!r.complete());
        assert_eq!(r.push_chunk(4096, chunks[1].1.to_vec()), Some(10_000));
        assert!(r.complete());
        assert_eq!(r.finish().unwrap(), data);
        // hash errado: completo mas recusado
        let mut bad = FileReceiver::new(2, "y".into(), 3, [0u8; 32]);
        bad.push_chunk(0, vec![1, 2, 3]);
        assert!(bad.complete() && bad.finish().is_none());
        // bloco alem do tamanho e recusado
        assert_eq!(bad.push_chunk(2, vec![9, 9]), None);
    }

    #[test]
    fn limite_de_recepcao_recusa_abuso() {
        assert!(!FileReceiver::accepts_offer(0));
        assert!(FileReceiver::accepts_offer(1));
        assert!(FileReceiver::accepts_offer(SHARED_FILE_MAX));
        assert!(!FileReceiver::accepts_offer(SHARED_FILE_MAX + 1));

        // Bloco vazio e bloco alem do tamanho sao recusados.
        let mut r = FileReceiver::new(1, "a".into(), 8, [0u8; 32]);
        assert_eq!(r.push_chunk(0, vec![]), None);
        assert_eq!(r.push_chunk(7, vec![1, 2]), None);
        // Blocos sobrepostos nao podem somar mais que `size`.
        assert_eq!(r.push_chunk(0, vec![1, 2, 3, 4, 5]), Some(5));
        assert_eq!(r.push_chunk(3, vec![6, 7, 8, 9, 10]), None);
        // Duplicata no mesmo offset e recusada.
        assert_eq!(r.push_chunk(0, vec![1, 2, 3, 4, 5]), None);

        // Numero de blocos limitado: nao da para encher o mapa com 1 byte cada.
        let mut many = FileReceiver::new(2, "b".into(), SHARED_FILE_MAX, [0u8; 32]);
        for i in 0..MAX_FILE_PARTS as u64 {
            let data = vec![0u8; 1];
            assert_eq!(many.push_chunk(i, data), Some(i + 1));
        }
        assert_eq!(many.push_chunk(MAX_FILE_PARTS as u64, vec![0u8; 1]), None);
        // Blocos sem buraco continuam remontando normalmente.
        let data: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let mut ok = FileReceiver::new(3, "c".into(), data.len() as u64, sha256_bytes(&data));
        assert!(ok.push_chunk(0, data.clone()).is_some());
        assert!(ok.complete());
        assert_eq!(ok.finish().unwrap(), data);

        // FileReject sobrevive ao JSON.
        let reject = SessionMessage::FileReject {
            transfer_id: 7,
            reason: "limite".into(),
        };
        assert_eq!(
            SessionMessage::decode(&reject.encode().unwrap()).unwrap(),
            reject
        );
    }

    #[test]
    fn audio_chunk_ida_e_volta() {
        let audio = SessionMessage::AudioChunk {
            stream_id: 7,
            offset: 0,
            data: vec![0u8; 1024],
        };
        assert_eq!(
            SessionMessage::decode(&audio.encode().unwrap()).unwrap(),
            audio
        );
    }

    #[test]
    fn acesso_fase4_ida_e_volta() {
        let auth = SessionMessage::AccessAuth {
            password: Some("s".into()),
            totp: Some("123456".into()),
        };
        assert_eq!(
            SessionMessage::decode(&auth.encode().unwrap()).unwrap(),
            auth
        );
        let result = SessionMessage::AccessResult {
            granted: true,
            permissions: crate::protocol::Permissions::VIEW_ONLY,
            reason: String::new(),
        };
        assert_eq!(
            SessionMessage::decode(&result.encode().unwrap()).unwrap(),
            result
        );
        let denied = SessionMessage::PermissionDenied {
            action: crate::access::Action::Files,
        };
        assert_eq!(
            SessionMessage::decode(&denied.encode().unwrap()).unwrap(),
            denied
        );
    }

    #[test]
    fn monitores_e_pasta_compartilhada_ida_e_volta() {
        let msgs = [
            SessionMessage::MonitorList { monitors: vec![] },
            SessionMessage::MonitorList {
                monitors: vec![MonitorInfo {
                    id: 1,
                    name: "DISPLAY2".into(),
                    width: 1024,
                    height: 768,
                    primary: false,
                    x: 1920,
                    y: 0,
                }],
            },
            SessionMessage::QualityConfig {
                max_fps: 30,
                bitrate_kbps: 4000,
                codec: VideoCodec::H264,
                frames: 0,
                monitor: Some(1),
            },
            SessionMessage::FileListRequest,
            SessionMessage::FileList {
                files: vec![SharedFile {
                    name: "a.txt".into(),
                    size: 3,
                }],
                detail: String::new(),
            },
            SessionMessage::FileRequest {
                name: "a.txt".into(),
            },
        ];
        for m in msgs {
            assert_eq!(SessionMessage::decode(&m.encode().unwrap()).unwrap(), m);
        }
        // monitor antigo (sem x/y) continua valido
        let antigo = br#"{"type":"monitor_list","monitors":[{"id":0,"name":"m","width":10,"height":10,"primary":true}]}"#;
        assert!(matches!(
            SessionMessage::decode(antigo).unwrap(),
            SessionMessage::MonitorList { monitors } if monitors[0].x == 0
        ));
    }

    #[test]
    fn quality_config_sem_frames_vale_um_e_media_info_ida_e_volta() {
        let antigo =
            br#"{"type":"quality_config","max_fps":30,"bitrate_kbps":2000,"codec":"raw_bgra"}"#;
        match SessionMessage::decode(antigo).unwrap() {
            SessionMessage::QualityConfig {
                frames, monitor, ..
            } => {
                assert_eq!(frames, 1);
                assert_eq!(monitor, None);
            }
            other => panic!("inesperado: {other:?}"),
        }
        let info = SessionMessage::MediaInfo {
            capture: "DXGI Desktop Duplication, monitor 0".into(),
            capture_notes: vec![],
            encoder: "H.264 via OpenH264".into(),
            codec: VideoCodec::H264,
            fallback: Some("VP9 (libvpx) nao integrado".into()),
        };
        assert_eq!(
            SessionMessage::decode(&info.encode().unwrap()).unwrap(),
            info
        );
    }
}
