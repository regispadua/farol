//! Fonte do sistema (o binario nao embute fontes: as do egui sao OFL/UFL,
//! licencas fora do `deny.toml` do projeto).

use std::path::PathBuf;
use std::sync::Arc;

use anyhow::{Result, bail};

const PROPORTIONAL: &[&str] = &[
    r"C:\Windows\Fonts\segoeui.ttf",
    r"C:\Windows\Fonts\arial.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/TTF/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu/DejaVuSans.ttf",
    "/usr/share/fonts/dejavu-sans-fonts/DejaVuSans.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationSans-Regular.ttf",
    "/usr/share/fonts/liberation-sans/LiberationSans-Regular.ttf",
    "/usr/share/fonts/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/truetype/noto/NotoSans-Regular.ttf",
    "/usr/share/fonts/google-noto/NotoSans-Regular.ttf",
];

const MONOSPACE: &[&str] = &[
    r"C:\Windows\Fonts\consola.ttf",
    r"C:\Windows\Fonts\cour.ttf",
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/TTF/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/truetype/liberation/LiberationMono-Regular.ttf",
];

fn first(env: &str, list: &[&str]) -> Option<PathBuf> {
    std::env::var_os(env)
        .map(PathBuf::from)
        .into_iter()
        .chain(list.iter().map(PathBuf::from))
        .find(|p| p.is_file())
}

/// Fonte proporcional encontrada (`FAROL_GUI_FONT` tem precedencia).
pub fn find_proportional() -> Option<PathBuf> {
    first("FAROL_GUI_FONT", PROPORTIONAL)
}

/// Instala as fontes do sistema no contexto; devolve o caminho usado.
pub fn install(ctx: &egui::Context) -> Result<PathBuf> {
    let Some(prop) = find_proportional() else {
        bail!(
            "nenhuma fonte do sistema encontrada; instale DejaVu/Liberation/Noto ou aponte FAROL_GUI_FONT para um .ttf"
        );
    };
    let mono = first("FAROL_GUI_FONT_MONO", MONOSPACE).unwrap_or_else(|| prop.clone());
    let mut fonts = egui::FontDefinitions::empty();
    fonts.font_data.insert(
        "sistema".into(),
        Arc::new(egui::FontData::from_owned(std::fs::read(&prop)?)),
    );
    fonts.font_data.insert(
        "sistema-mono".into(),
        Arc::new(egui::FontData::from_owned(std::fs::read(&mono)?)),
    );
    fonts
        .families
        .insert(egui::FontFamily::Proportional, vec!["sistema".into()]);
    fonts.families.insert(
        egui::FontFamily::Monospace,
        vec!["sistema-mono".into(), "sistema".into()],
    );
    ctx.set_fonts(fonts);
    Ok(prop)
}
