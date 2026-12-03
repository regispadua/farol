//! Aceite visual da sessao pelo usuario do host.
//!
//! Sem `--headless`, sem `--accept-all` e sem senha de acesso nao assistido,
//! o agente abre o dialogo do `farol-gui` (processo separado, para o agente
//! continuar sem dependencia de interface grafica) e espera a resposta:
//!
//! ```text
//! farol-gui consent --session <id> --peer <ID> --fingerprint <hex>
//!                   --permissions view,input,... --timeout <s>
//! stdout: accept | reject | timeout     (codigo de saida 0 so para accept)
//! ```
//!
//! Qualquer outra coisa (programa ausente, erro, saida estranha, prazo
//! estourado) e recusa: o padrao seguro e nao abrir a sessao.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use farol_core::protocol::Permissions;

/// Prazo padrao do dialogo (o servidor desiste da oferta em 30 s).
pub const DEFAULT_TIMEOUT_SECS: u64 = 20;
/// Prazo maximo aceito.
pub const MAX_TIMEOUT_SECS: u64 = 25;

/// Configuracao.
#[derive(Debug, Clone)]
pub struct ConsentSettings {
    /// Programa do dialogo (`farol-gui`); `None` = sem interface de aceite.
    pub program: Option<PathBuf>,
    /// Prazo para o usuario responder.
    pub timeout: Duration,
}

/// Resultado.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Usuario aceitou.
    Accept,
    /// Usuario recusou (ou fechou a janela).
    Reject,
    /// Ninguem respondeu no prazo.
    Timeout,
    /// Nao foi possivel mostrar o dialogo.
    Unavailable(String),
}

impl Outcome {
    /// Rotulo para auditoria.
    pub fn label(&self) -> String {
        match self {
            Outcome::Accept => "accept".into(),
            Outcome::Reject => "reject".into(),
            Outcome::Timeout => "timeout".into(),
            Outcome::Unavailable(why) => format!("unavailable: {why}"),
        }
    }

    /// Motivo legivel da recusa.
    pub fn reject_reason(&self) -> String {
        match self {
            Outcome::Accept => "aceito".into(),
            Outcome::Reject => "recusado pelo usuario do host".into(),
            Outcome::Timeout => "sem resposta do usuario do host no prazo".into(),
            Outcome::Unavailable(why) => format!("dialogo de aceite indisponivel ({why})"),
        }
    }
}

/// `farol-gui` ao lado do executavel do agente, se existir.
pub fn default_program() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe
        .parent()?
        .join(format!("farol-gui{}", std::env::consts::EXE_SUFFIX));
    p.is_file().then_some(p)
}

/// Interpreta a resposta do dialogo.
pub fn parse_answer(success: bool, stdout: &str) -> Outcome {
    match (success, stdout.lines().next().map(str::trim)) {
        (true, Some("accept")) => Outcome::Accept,
        (_, Some("timeout")) => Outcome::Timeout,
        (_, Some("reject")) => Outcome::Reject,
        (_, other) => {
            Outcome::Unavailable(format!("resposta inesperada: {:?}", other.unwrap_or("")))
        }
    }
}

/// Mostra o dialogo e espera a decisao (no maximo `timeout` + 5 s).
pub async fn ask(
    settings: &ConsentSettings,
    session: &str,
    peer: &str,
    fingerprint: &str,
    permissions: Permissions,
) -> Outcome {
    let Some(program) = settings.program.as_deref() else {
        return Outcome::Unavailable("farol-gui nao encontrado; use --consent-ui".into());
    };
    run(
        program,
        settings.timeout,
        session,
        peer,
        fingerprint,
        permissions,
    )
    .await
}

async fn run(
    program: &Path,
    timeout: Duration,
    session: &str,
    peer: &str,
    fingerprint: &str,
    permissions: Permissions,
) -> Outcome {
    let mut cmd = tokio::process::Command::new(program);
    cmd.arg("consent")
        .args(["--session", session, "--peer", peer])
        .args(["--fingerprint", fingerprint])
        .args(["--permissions", &permissions.to_list()])
        .args(["--timeout", &timeout.as_secs().to_string()])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    cmd.creation_flags(0x0800_0000); // CREATE_NO_WINDOW: sem console extra
    let child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => return Outcome::Unavailable(format!("{}: {e}", program.display())),
    };
    match tokio::time::timeout(timeout + Duration::from_secs(5), child.wait_with_output()).await {
        Ok(Ok(out)) => parse_answer(out.status.success(), &String::from_utf8_lossy(&out.stdout)),
        Ok(Err(e)) => Outcome::Unavailable(e.to_string()),
        // `kill_on_drop` encerra o dialogo
        Err(_) => Outcome::Timeout,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn respostas_do_dialogo() {
        assert_eq!(parse_answer(true, "accept\n"), Outcome::Accept);
        // "accept" com codigo de erro nao vale
        assert!(matches!(
            parse_answer(false, "accept"),
            Outcome::Unavailable(_)
        ));
        assert_eq!(parse_answer(false, "reject"), Outcome::Reject);
        assert_eq!(parse_answer(false, "timeout"), Outcome::Timeout);
        assert!(matches!(parse_answer(true, ""), Outcome::Unavailable(_)));
        assert!(matches!(
            parse_answer(true, "ACCEPT"),
            Outcome::Unavailable(_)
        ));
        assert_eq!(Outcome::Timeout.label(), "timeout");
    }

    #[tokio::test]
    async fn sem_programa_ou_programa_inexistente_recusa() {
        let s = ConsentSettings {
            program: None,
            timeout: Duration::from_secs(1),
        };
        assert!(matches!(
            ask(&s, "s", "p", "f", Permissions::FULL).await,
            Outcome::Unavailable(_)
        ));
        let s = ConsentSettings {
            program: Some(PathBuf::from("nao-existe-farol-gui-xyz")),
            timeout: Duration::from_secs(1),
        };
        assert!(matches!(
            ask(&s, "s", "p", "f", Permissions::FULL).await,
            Outcome::Unavailable(_)
        ));
    }
}
