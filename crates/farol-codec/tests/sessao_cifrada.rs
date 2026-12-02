//! Integracao: H.264 -> fragmentos `VideoChunk` -> cifra hibrida da sessao -> remontagem -> decode.

use farol_codec::{
    EncoderSettings, FrameEncoder, H264Encoder, SessionDecoder, psnr_bgra, select_encoder,
    synthetic_desktop,
};
use farol_core::crypto::session::{EphemeralKeyPair, SessionCipher};
use farol_core::ids::new_session_id;
use farol_core::session_proto::{
    SessionMessage, VideoChunkAssembler, VideoCodec, fragment_video_frame,
};

fn ciphers() -> (SessionCipher, SessionCipher) {
    let session = new_session_id();
    let host = EphemeralKeyPair::generate().unwrap();
    let ctrl = EphemeralKeyPair::generate().unwrap();
    let (ct, host_shared) = host
        .encapsulate_ml_kem(&ctrl.ml_kem_public_bytes())
        .unwrap();
    let ctrl_shared = ctrl.decapsulate_ml_kem(&ct).unwrap();
    let h = host.derive_cipher_hybrid(&ctrl.public_bytes(), &host_shared, &session, false);
    let c = ctrl.derive_cipher_hybrid(&host.public_bytes(), &ctrl_shared, &session, true);
    (h, c)
}

#[test]
fn h264_atravessa_sessao_cifrada_e_remonta() {
    let (host, ctrl) = ciphers();
    let (w, h) = (640u32, 360u32);
    let mut enc = H264Encoder::new(&EncoderSettings {
        bitrate_kbps: 20_000,
        ..EncoderSettings::default()
    })
    .unwrap();
    let mut dec = SessionDecoder::new(None);
    let mut asm = VideoChunkAssembler::default();
    let mut total_wire = 0usize;
    for t in 0..10u32 {
        let src = synthetic_desktop(w, h, t);
        let f = enc.encode(w, h, &src).unwrap().expect("quadro");
        let chunks = fragment_video_frame(
            u64::from(t),
            0,
            f.width,
            f.height,
            f.codec,
            f.keyframe,
            &f.data,
        );
        let mut done = None;
        for chunk in chunks {
            let plain = chunk.encode().unwrap();
            let (seq, sealed) = host.encrypt_next(&plain).unwrap();
            assert!(
                !sealed.windows(16).any(|win| win == &f.data[..16]),
                "bitstream nao pode aparecer em claro"
            );
            total_wire += sealed.len();
            let opened = ctrl.decrypt(seq, &sealed).unwrap();
            if let Some(frame) = asm.push(SessionMessage::decode(&opened).unwrap()) {
                done = Some(frame);
            }
        }
        let SessionMessage::VideoFrame {
            width,
            height,
            codec,
            keyframe,
            data,
            ..
        } = done.expect("quadro remontado")
        else {
            panic!("esperava VideoFrame");
        };
        assert_eq!(codec, VideoCodec::H264);
        let out = dec
            .decode(codec, width, height, keyframe, &data)
            .unwrap()
            .expect("imagem");
        let psnr = psnr_bgra(&src, &out.bgra);
        assert!(psnr > 28.0, "quadro {t}: psnr {psnr}");
    }
    let raw = (w * h * 4 * 10) as usize;
    assert!(
        total_wire * 5 < raw,
        "trafego cifrado {total_wire} vs bruto {raw}"
    );
}

#[test]
fn fragmento_adulterado_e_recusado_pela_cifra() {
    let (host, ctrl) = ciphers();
    let mut enc = select_encoder(VideoCodec::H264, &EncoderSettings::default()).encoder;
    let src = synthetic_desktop(320, 240, 0);
    let f = enc.encode(320, 240, &src).unwrap().unwrap();
    let chunk = fragment_video_frame(1, 0, f.width, f.height, f.codec, f.keyframe, &f.data)
        .remove(0)
        .encode()
        .unwrap();
    let (seq, mut sealed) = host.encrypt_next(&chunk).unwrap();
    sealed[10] ^= 0x01;
    assert!(ctrl.decrypt(seq, &sealed).is_err());
}

#[test]
fn bruto_de_fallback_atravessa_sessao() {
    let (host, ctrl) = ciphers();
    let sel = select_encoder(VideoCodec::RawBgra, &EncoderSettings::default());
    let mut enc = sel.encoder;
    let src = synthetic_desktop(200, 100, 0);
    let f = enc.encode(200, 100, &src).unwrap().unwrap();
    let mut asm = VideoChunkAssembler::default();
    let mut got = None;
    for chunk in fragment_video_frame(7, 0, f.width, f.height, f.codec, true, &f.data) {
        let (seq, sealed) = host.encrypt_next(&chunk.encode().unwrap()).unwrap();
        got = asm.push(SessionMessage::decode(&ctrl.decrypt(seq, &sealed).unwrap()).unwrap());
    }
    let Some(SessionMessage::VideoFrame { data, .. }) = got else {
        panic!("sem quadro");
    };
    let out = SessionDecoder::new(None)
        .decode(VideoCodec::RawBgra, 200, 100, true, &data)
        .unwrap()
        .unwrap();
    assert_eq!(out.bgra, src);
}
