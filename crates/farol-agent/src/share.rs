//! Pasta compartilhada do host (`--share-dir`): o controlador lista e baixa
//! arquivos dela. Sem a opcao, nada do disco do host e oferecido.
//!
//! Regras: so arquivos comuns direto na pasta (sem subpastas, sem links
//! simbolicos), nome exatamente como listado, ate `SHARED_FILE_MAX` bytes.

use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use anyhow::{Context, Result, bail};
use farol_core::session_proto::{SHARED_FILE_MAX, SHARED_LIST_MAX, SharedFile};

static SHARE_DIR: OnceLock<PathBuf> = OnceLock::new();

/// Registra a pasta (uma vez, no inicio).
pub fn configure(dir: Option<PathBuf>) {
    if let Some(d) = dir {
        let _ = SHARE_DIR.set(d);
    }
}

/// Pasta configurada.
pub fn dir() -> Option<&'static Path> {
    SHARE_DIR.get().map(PathBuf::as_path)
}

/// Nome simples, sem caminho, sem fluxo alternativo (NTFS) e sem `.`/`..`.
pub fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 255
        && name != "."
        && name != ".."
        && !name.contains(['/', '\\', ':', '\0'])
}

/// Lista os arquivos comuns da pasta (ordem alfabetica, no maximo
/// `SHARED_LIST_MAX`). Devolve tambem uma observacao legivel.
pub fn list(dir: &Path) -> Result<(Vec<SharedFile>, String)> {
    let mut files = Vec::new();
    let mut skipped = 0usize;
    for entry in std::fs::read_dir(dir).with_context(|| format!("pasta {}", dir.display()))? {
        let entry = entry?;
        let meta = std::fs::symlink_metadata(entry.path())?;
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            skipped += 1;
            continue;
        };
        if !meta.is_file() || !valid_name(&name) {
            skipped += 1;
            continue;
        }
        files.push(SharedFile {
            name,
            size: meta.len(),
        });
    }
    files.sort_by(|a, b| a.name.cmp(&b.name));
    let mut detail = String::new();
    if files.len() > SHARED_LIST_MAX {
        detail = format!("mostrando {SHARED_LIST_MAX} de {} arquivo(s)", files.len());
        files.truncate(SHARED_LIST_MAX);
    }
    if skipped > 0 {
        if !detail.is_empty() {
            detail.push_str("; ");
        }
        detail.push_str(&format!(
            "{skipped} item(ns) ignorado(s) (subpasta, link ou nome invalido)"
        ));
    }
    Ok((files, detail))
}

/// Le um arquivo pedido pelo controlador, com todas as verificacoes.
///
/// Abre o arquivo uma unica vez e confere tamanho/tipo pelo descritor aberto,
/// limitando a leitura a `SHARED_FILE_MAX + 1` bytes. Isso elimina a corrida
/// entre `metadata` e `read` (o arquivo pode crescer ou ser trocado no meio).
pub fn read(dir: &Path, name: &str) -> Result<Vec<u8>> {
    use std::io::Read;

    if !valid_name(name) {
        bail!("nome invalido: {name:?}");
    }
    let path = dir.join(name);
    let file = std::fs::File::open(&path).with_context(|| format!("{name}: nao encontrado"))?;
    let meta = file
        .metadata()
        .with_context(|| format!("{name}: falha ao consultar metadados"))?;
    if !meta.is_file() {
        bail!("{name}: nao e um arquivo comum");
    }
    if meta.len() > SHARED_FILE_MAX {
        bail!(
            "{name}: {} bytes, acima do limite de {} bytes",
            meta.len(),
            SHARED_FILE_MAX
        );
    }
    let mut data = Vec::with_capacity(meta.len() as usize);
    file.take(SHARED_FILE_MAX + 1)
        .read_to_end(&mut data)
        .with_context(|| format!("{name}: falha ao ler"))?;
    if data.len() as u64 > SHARED_FILE_MAX {
        bail!("{name}: cresceu acima do limite durante a leitura");
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pasta_compartilhada_lista_e_le_so_o_permitido() {
        let base = std::env::temp_dir().join(format!("farol-share-unit-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let dir = base.join("pub");
        std::fs::create_dir_all(dir.join("sub")).unwrap();
        std::fs::write(dir.join("b.txt"), b"bb").unwrap();
        std::fs::write(dir.join("a.txt"), b"a").unwrap();
        std::fs::write(base.join("segredo.txt"), b"x").unwrap();
        std::fs::write(dir.join("sub").join("c.txt"), b"c").unwrap();

        let (files, detail) = list(&dir).unwrap();
        let names: Vec<_> = files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(names, ["a.txt", "b.txt"]);
        assert_eq!(files[1].size, 2);
        assert!(detail.contains("1 item"), "{detail}");

        assert_eq!(read(&dir, "b.txt").unwrap(), b"bb");
        for bad in [
            "../segredo.txt",
            "..",
            "sub/c.txt",
            "sub\\c.txt",
            "a.txt:fluxo",
            "",
            "sub",
            "nao-existe",
        ] {
            assert!(read(&dir, bad).is_err(), "{bad}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }
}
