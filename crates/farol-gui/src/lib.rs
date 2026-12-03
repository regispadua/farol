//! Interface grafica do Farol (primeira etapa).
//!
//! - Cliente controlador: tela de conexao com recentes/favoritos, sessao com
//!   video decodificado em tempo real, entrada de teclado/mouse e barra de
//!   status (caminho, codec, FPS, RTT).
//! - Dialogo de aceite no host (`farol-gui consent`), chamado pelo agente.
//!
//! O nucleo (protocolo, cifra, rede, codec) continua nos crates existentes;
//! aqui ficam so o estado da interface ([`state`], [`input_map`],
//! [`recents`], [`consent`]), o motor de sessao sem egui ([`engine`]) e as
//! telas ([`app`]) com a janela nativa ([`shell`]).

pub mod app;
pub mod consent;
pub mod engine;
pub mod fonts;
pub mod input_map;
pub mod recents;
pub mod shell;
pub mod state;

/// Gravacao `.frec`, verificacao e agenda Wake-on-LAN do `farol-client`
/// (mesmo codigo e mesmo `wol.json`).
#[path = "../../farol-client/src/fase6.rs"]
pub mod fase6;

/// Mesma identidade e diretorio de dados do `farol-client` (TOFU incluso).
#[path = "../../farol-client/src/identity_store.rs"]
pub mod identity_store;
