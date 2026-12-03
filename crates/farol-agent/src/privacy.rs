//! Modo privacidade do host (Fase 6).
//!
//! Windows: janela preta em tela cheia (todas as telas), sempre no topo,
//! transparente a cliques e marcada com `WDA_EXCLUDEFROMCAPTURE` (Windows 10
//! 2004+): quem esta na frente do host ve a tela coberta, a captura remota
//! (DXGI/GDI) continua vendo a area de trabalho. Se o sistema nao aceita a
//! exclusao, a janela nao e mostrada (senao o controlador veria preto) e o
//! pedido e recusado com o motivo. Bloqueio da entrada local (`BlockInput`) e
//! opcional (`--privacy-block-input`), exige processo elevado e o sistema
//! sempre o libera com Ctrl+Alt+Del.
//!
//! Sempre com prazo (`lease_secs`, renovavel): se o controlador sumir, a tela
//! volta sozinha. Uma sessao por vez.

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use farol_core::ids::SessionId;
use farol_core::session_proto::{PRIVACY_LEASE_MAX, SessionMessage};

static BLOCK_INPUT: AtomicBool = AtomicBool::new(false);

/// Liga a tentativa de bloquear teclado/mouse locais (exige elevacao).
pub fn configure(block_input: bool) {
    BLOCK_INPUT.store(block_input, Ordering::SeqCst);
}

struct Active {
    session: SessionId,
    until: Instant,
    screen_hidden: bool,
    input_blocked: bool,
    detail: String,
    #[cfg(windows)]
    _overlay: Option<native::Overlay>,
}

static STATE: Mutex<Option<Active>> = Mutex::new(None);

/// Resultado aplicado (vira `PrivacyStatus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Applied {
    /// Ativo para esta sessao.
    pub enabled: bool,
    /// Tela local coberta.
    pub screen_hidden: bool,
    /// Entrada local bloqueada.
    pub input_blocked: bool,
    /// Segundos restantes.
    pub expires_in_secs: u32,
    /// Detalhe.
    pub detail: String,
}

impl Applied {
    fn off(detail: impl Into<String>) -> Self {
        Self {
            enabled: false,
            screen_hidden: false,
            input_blocked: false,
            expires_in_secs: 0,
            detail: detail.into(),
        }
    }

    fn of(a: &Active) -> Self {
        Self {
            enabled: true,
            screen_hidden: a.screen_hidden,
            input_blocked: a.input_blocked,
            expires_in_secs: a.until.saturating_duration_since(Instant::now()).as_secs() as u32,
            detail: a.detail.clone(),
        }
    }

    /// Mensagem de sessao correspondente.
    pub fn to_message(&self) -> SessionMessage {
        SessionMessage::PrivacyStatus {
            enabled: self.enabled,
            screen_hidden: self.screen_hidden,
            input_blocked: self.input_blocked,
            expires_in_secs: self.expires_in_secs,
            detail: self.detail.clone(),
        }
    }
}

fn state() -> std::sync::MutexGuard<'static, Option<Active>> {
    STATE.lock().unwrap_or_else(|p| p.into_inner())
}

/// Liga (ou renova) o modo privacidade para a sessao.
pub fn enable(session: SessionId, lease_secs: u32, headless: bool) -> Applied {
    let lease = Duration::from_secs(u64::from(lease_secs.clamp(1, PRIVACY_LEASE_MAX)));
    let mut st = state();
    if let Some(a) = st.as_mut() {
        if a.session != session {
            return Applied::off("modo privacidade ja em uso por outra sessao");
        }
        a.until = Instant::now() + lease;
        return Applied::of(a);
    }
    let block = BLOCK_INPUT.load(Ordering::SeqCst);
    let active = if headless {
        Active {
            session,
            until: Instant::now() + lease,
            screen_hidden: false,
            input_blocked: false,
            detail: "headless: estado simulado, sem efeito na tela local".into(),
            #[cfg(windows)]
            _overlay: None,
        }
    } else {
        match native_enable(block) {
            Ok(n) => n.into_active(session, Instant::now() + lease),
            Err(e) => return Applied::off(e),
        }
    };
    let applied = Applied::of(&active);
    *st = Some(active);
    applied
}

/// Desliga, se a sessao for a dona. `None` = nada a fazer.
pub fn disable(session: SessionId) -> Option<Applied> {
    let mut st = state();
    if st.as_ref().is_some_and(|a| a.session == session) {
        *st = None; // derruba a janela (Drop)
        Some(Applied::off("desligado"))
    } else {
        None
    }
}

/// Encerra o modo se o prazo venceu; devolve a sessao afetada.
pub fn expire_now() -> Option<SessionId> {
    let mut st = state();
    if st.as_ref().is_some_and(|a| Instant::now() >= a.until) {
        st.take().map(|a| a.session)
    } else {
        None
    }
}

/// Estado atual visto pela sessao.
pub fn status(session: SessionId) -> Applied {
    match state().as_ref() {
        Some(a) if a.session == session => Applied::of(a),
        Some(_) => Applied::off("modo privacidade ativo para outra sessao"),
        None => Applied::off("inativo"),
    }
}

struct Native {
    screen_hidden: bool,
    input_blocked: bool,
    detail: String,
    #[cfg(windows)]
    overlay: Option<native::Overlay>,
}

impl Native {
    fn into_active(self, session: SessionId, until: Instant) -> Active {
        Active {
            session,
            until,
            screen_hidden: self.screen_hidden,
            input_blocked: self.input_blocked,
            detail: self.detail,
            #[cfg(windows)]
            _overlay: self.overlay,
        }
    }
}

#[cfg(windows)]
fn native_enable(block_input: bool) -> Result<Native, String> {
    let overlay = native::Overlay::open(native::OverlayOptions {
        rect: native::virtual_screen(),
        color: 0x0000_0000,
        block_input,
        exclude_from_capture: true,
    })?;
    if overlay.display_affinity() != native::EXCLUDE_FROM_CAPTURE {
        return Err("afinidade de exibicao nao confirmada; tela nao coberta".into());
    }
    let input_blocked = overlay.input_blocked;
    let input = if !block_input {
        "entrada local nao bloqueada (use --privacy-block-input)".to_string()
    } else if input_blocked {
        "entrada local bloqueada (Ctrl+Alt+Del libera)".to_string()
    } else {
        "entrada local NAO bloqueada: BlockInput exige processo elevado".to_string()
    };
    Ok(Native {
        screen_hidden: true,
        input_blocked,
        detail: format!("tela local coberta, fora da captura (WDA_EXCLUDEFROMCAPTURE); {input}"),
        overlay: Some(overlay),
    })
}

#[cfg(not(windows))]
fn native_enable(_block_input: bool) -> Result<Native, String> {
    Err("modo privacidade ainda nao suportado nesta plataforma (Linux: pendente)".into())
}

#[cfg(windows)]
pub mod native {
    //! Janela de cobertura excluida da captura (Win32).

    use std::ptr::{null, null_mut};
    use std::thread::JoinHandle;

    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{
        BeginPaint, CreateSolidBrush, DT_CENTER, DT_SINGLELINE, DT_VCENTER, DeleteObject,
        DrawTextW, EndPaint, PAINTSTRUCT, SetBkMode, SetTextColor, TRANSPARENT,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::BlockInput;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetClientRect,
        GetMessageW, GetSystemMetrics, GetWindowDisplayAffinity, LWA_ALPHA, MSG, PostMessageW,
        PostQuitMessage, RegisterClassW, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN,
        SM_YVIRTUALSCREEN, SW_SHOWNOACTIVATE, SetLayeredWindowAttributes, SetWindowDisplayAffinity,
        ShowWindow, TranslateMessage, WDA_EXCLUDEFROMCAPTURE, WM_CLOSE, WM_DESTROY, WM_PAINT,
        WNDCLASSW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
        WS_EX_TRANSPARENT, WS_POPUP,
    };

    /// Opcoes da janela.
    pub struct OverlayOptions {
        /// x, y, largura, altura (coordenadas da area de trabalho virtual).
        pub rect: (i32, i32, i32, i32),
        /// COLORREF `0x00BBGGRR`.
        pub color: u32,
        /// Tentar `BlockInput`.
        pub block_input: bool,
        /// Aplicar `WDA_EXCLUDEFROMCAPTURE` (sempre `true` fora dos testes de
        /// controle negativo).
        pub exclude_from_capture: bool,
    }

    /// Janela ativa; fecha no `Drop`.
    pub struct Overlay {
        hwnd: isize,
        thread: Option<JoinHandle<()>>,
        /// `BlockInput` aceito.
        pub input_blocked: bool,
    }

    /// Area de trabalho virtual (todas as telas).
    pub fn virtual_screen() -> (i32, i32, i32, i32) {
        // SAFETY: sem ponteiros.
        unsafe {
            (
                GetSystemMetrics(SM_XVIRTUALSCREEN),
                GetSystemMetrics(SM_YVIRTUALSCREEN),
                GetSystemMetrics(SM_CXVIRTUALSCREEN),
                GetSystemMetrics(SM_CYVIRTUALSCREEN),
            )
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        // SAFETY: chamado pelo sistema com hwnd valido desta thread.
        unsafe {
            match msg {
                WM_PAINT => {
                    let mut ps: PAINTSTRUCT = std::mem::zeroed();
                    let hdc = BeginPaint(hwnd, &mut ps);
                    let mut rc: RECT = std::mem::zeroed();
                    GetClientRect(hwnd, &mut rc);
                    SetBkMode(hdc, TRANSPARENT as i32);
                    SetTextColor(hdc, 0x00C0_C0C0);
                    let text = wide("Farol: sessao remota em modo privacidade");
                    DrawTextW(
                        hdc,
                        text.as_ptr(),
                        -1,
                        &mut rc,
                        DT_CENTER | DT_VCENTER | DT_SINGLELINE,
                    );
                    EndPaint(hwnd, &ps);
                    0
                }
                WM_DESTROY => {
                    PostQuitMessage(0);
                    0
                }
                _ => DefWindowProcW(hwnd, msg, w, l),
            }
        }
    }

    impl Overlay {
        /// Cria a janela numa thread propria (com laco de mensagens).
        pub fn open(opts: OverlayOptions) -> Result<Self, String> {
            let (tx, rx) = std::sync::mpsc::channel::<Result<(isize, bool), String>>();
            let thread = std::thread::Builder::new()
                .name("farol-privacidade".into())
                .spawn(move || {
                    // SAFETY: Win32 na propria thread; ponteiros para buffers vivos.
                    unsafe {
                        let hinst = GetModuleHandleW(null());
                        let class = wide(&format!("FarolPrivacy{:06x}", opts.color));
                        let brush = CreateSolidBrush(opts.color);
                        let wc = WNDCLASSW {
                            style: 0,
                            lpfnWndProc: Some(wndproc),
                            cbClsExtra: 0,
                            cbWndExtra: 0,
                            hInstance: hinst,
                            hIcon: null_mut(),
                            hCursor: null_mut(),
                            hbrBackground: brush,
                            lpszMenuName: null(),
                            lpszClassName: class.as_ptr(),
                        };
                        RegisterClassW(&wc); // 0 se ja existe: segue
                        let title = wide("Farol privacidade");
                        let (x, y, w, h) = opts.rect;
                        let hwnd = CreateWindowExW(
                            WS_EX_TOPMOST
                                | WS_EX_LAYERED
                                | WS_EX_TRANSPARENT
                                | WS_EX_TOOLWINDOW
                                | WS_EX_NOACTIVATE,
                            class.as_ptr(),
                            title.as_ptr(),
                            WS_POPUP,
                            x,
                            y,
                            w,
                            h,
                            null_mut(),
                            null_mut(),
                            hinst,
                            null(),
                        );
                        if hwnd.is_null() {
                            DeleteObject(brush);
                            let _ = tx.send(Err("CreateWindowExW falhou (sem desktop interativo?)".into()));
                            return;
                        }
                        SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA);
                        if opts.exclude_from_capture
                            && SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0
                        {
                            DestroyWindow(hwnd);
                            DeleteObject(brush);
                            let _ = tx.send(Err(
                                "WDA_EXCLUDEFROMCAPTURE recusado (exige Windows 10 2004+); tela nao coberta para nao cegar o controlador"
                                    .into(),
                            ));
                            return;
                        }
                        ShowWindow(hwnd, SW_SHOWNOACTIVATE);
                        let blocked = opts.block_input && BlockInput(1) != 0;
                        let _ = tx.send(Ok((hwnd as isize, blocked)));
                        let mut msg: MSG = std::mem::zeroed();
                        while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                            TranslateMessage(&msg);
                            DispatchMessageW(&msg);
                        }
                        if blocked {
                            BlockInput(0);
                        }
                        DeleteObject(brush);
                    }
                })
                .map_err(|e| format!("thread da janela: {e}"))?;
            match rx.recv() {
                Ok(Ok((hwnd, input_blocked))) => Ok(Self {
                    hwnd,
                    thread: Some(thread),
                    input_blocked,
                }),
                Ok(Err(e)) => {
                    let _ = thread.join();
                    Err(e)
                }
                Err(_) => Err("thread da janela terminou sem resposta".into()),
            }
        }

        /// Afinidade de exibicao aplicada (`WDA_*`).
        pub fn display_affinity(&self) -> u32 {
            let mut a = 0u32;
            // SAFETY: hwnd valido enquanto `self` existe.
            unsafe { GetWindowDisplayAffinity(self.hwnd as HWND, &mut a) };
            a
        }
    }

    impl Drop for Overlay {
        fn drop(&mut self) {
            // SAFETY: hwnd pertence a thread da janela; WM_CLOSE -> DestroyWindow -> WM_QUIT.
            unsafe {
                PostMessageW(self.hwnd as HWND, WM_CLOSE, 0, 0);
            }
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// `WDA_EXCLUDEFROMCAPTURE`.
    pub const EXCLUDE_FROM_CAPTURE: u32 = WDA_EXCLUDEFROMCAPTURE;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_liga_renova_recusa_outra_sessao_e_expira() {
        let a = farol_core::ids::new_session_id();
        let b = farol_core::ids::new_session_id();
        let on = enable(a, 60, true);
        assert!(on.enabled && !on.screen_hidden);
        assert!(on.detail.contains("simulado"));
        assert!(!enable(b, 60, true).enabled, "segunda sessao recusada");
        assert!(
            enable(a, 1, true).expires_in_secs <= 1,
            "renovacao troca o prazo"
        );
        std::thread::sleep(Duration::from_millis(1100));
        assert_eq!(expire_now(), Some(a));
        assert!(!status(a).enabled);
        let on_b = enable(b, 600_000, true);
        assert!(on_b.expires_in_secs <= PRIVACY_LEASE_MAX, "prazo limitado");
        assert!(disable(a).is_none(), "so a dona desliga");
        assert!(disable(b).is_some());
    }

    /// Abre uma janela magenta 200x200 em (0,0) e conta pixels magenta num
    /// quadro DXGI. `None` = ambiente sem janela/DXGI.
    #[cfg(windows)]
    fn magenta_na_captura(exclude: bool) -> Option<usize> {
        let overlay = match native::Overlay::open(native::OverlayOptions {
            rect: (0, 0, 200, 200),
            color: 0x00FF_00FF,
            block_input: false,
            exclude_from_capture: exclude,
        }) {
            Ok(o) => o,
            Err(e) => {
                eprintln!("sem janela neste ambiente: {e}");
                return None;
            }
        };
        if exclude {
            assert_eq!(overlay.display_affinity(), native::EXCLUDE_FROM_CAPTURE);
        }
        std::thread::sleep(Duration::from_millis(300));
        let opened = farol_capture::open(&farol_capture::CaptureOptions {
            backend: farol_capture::Backend::Dxgi,
            ..Default::default()
        });
        let Ok(mut cap) = opened.map(|o| o.capturer) else {
            eprintln!("DXGI indisponivel");
            return None;
        };
        let mut frame = None;
        for _ in 0..30 {
            if let Ok(Some(f)) = cap.capture(Duration::from_millis(100)) {
                frame = Some(f);
                break;
            }
        }
        drop(overlay);
        let f = frame?;
        let mut magenta = 0;
        for y in 0..200usize.min(f.height as usize) {
            for x in 0..200usize.min(f.width as usize) {
                let i = (y * f.width as usize + x) * 4;
                if f.bgra[i] == 255 && f.bgra[i + 1] == 0 && f.bgra[i + 2] == 255 {
                    magenta += 1;
                }
            }
        }
        Some(magenta)
    }

    /// Janelas reais pequenas (~1 s cada). Controle negativo: sem a exclusao a
    /// janela TEM de aparecer no quadro; so entao a ausencia com exclusao prova
    /// algo. Sem desktop/DXGI, ou se o monitor capturado nao contem (0,0), so
    /// registra.
    #[cfg(windows)]
    #[test]
    fn janela_de_privacidade_fica_fora_da_captura() {
        let Some(controle) = magenta_na_captura(false) else {
            return;
        };
        if controle < 30_000 {
            eprintln!("inconclusivo: janela sem exclusao nao apareceu no quadro ({controle} px)");
            return;
        }
        let com_exclusao = magenta_na_captura(true).expect("segunda captura");
        eprintln!("controle={controle} px magenta, com exclusao={com_exclusao} px");
        assert!(
            com_exclusao < 1000,
            "janela apareceu na captura: {com_exclusao} px magenta"
        );
    }
}
