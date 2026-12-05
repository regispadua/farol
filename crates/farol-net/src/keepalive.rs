//! Keepalive periodico da conexao com o servidor de sinalizacao.
//!
//! O servidor expira registros sem atividade (`DEFAULT_REGISTRATION_TTL_SECS`).
//! Um agente hospedeiro pode ficar horas ocioso sem abrir streams; este modulo
//! envia um `Ping` em stream propria a cada [`DEFAULT_PERIOD`], o que renova o
//! TTL no servidor sem manter trafego de sessao artificial.

use std::time::Duration;

use farol_core::framing::encode_frame;
use farol_core::protocol::{Envelope, Message};
use tracing::debug;

/// Periodo padrao (bem abaixo do TTL de registro de 45 s).
pub const DEFAULT_PERIOD: Duration = Duration::from_secs(15);

/// Inicia a tarefa de keepalive para `connection` (encerra quando a conexao cai).
pub fn spawn(connection: quinn::Connection) {
    tokio::spawn(run(connection, DEFAULT_PERIOD));
}

/// Envia `Ping` a cada `period` ate a conexao fechar.
pub async fn run(connection: quinn::Connection, period: Duration) {
    let mut tick = tokio::time::interval(period);
    loop {
        tick.tick().await;
        if connection.close_reason().is_some() {
            return;
        }
        match connection.open_bi().await {
            Ok((mut send, mut recv)) => {
                let nonce = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(1);
                let envelope = Envelope::new(Message::Ping { nonce });
                let Ok(frame) = encode_frame(&envelope) else {
                    continue;
                };
                if send.write_all(&frame).await.is_err() {
                    return;
                }
                send.finish().ok();
                // drena a resposta (Pong) para nao resetar o stream
                let _ = tokio::time::timeout(Duration::from_secs(5), recv.read_to_end(256)).await;
            }
            Err(err) => {
                debug!(%err, "keepalive: conexao encerrada");
                return;
            }
        }
    }
}
