//! Linux: wlr-screencopy (Wayland: sway, Hyprland, river, labwc...) e X11 `GetImage`.
//!
//! Ambos em Rust puro (`wayland-client` com backend `rs`, `x11rb` com
//! `RustConnection`): nao exigem libwayland/libxcb em C. GNOME e KDE nao
//! expoem wlr-screencopy; neles a captura Wayland exige o portal
//! `org.freedesktop.portal.ScreenCast` + PipeWire (pendente).

use std::os::fd::AsFd;
use std::os::unix::fs::FileExt;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use wayland_client::globals::{GlobalListContents, registry_queue_init};
use wayland_client::protocol::{wl_buffer, wl_output, wl_registry, wl_shm, wl_shm_pool};
use wayland_client::{Connection, Dispatch, EventQueue, Proxy, QueueHandle, WEnum};
use wayland_protocols_wlr::screencopy::v1::client::{
    zwlr_screencopy_frame_v1::{self, ZwlrScreencopyFrameV1},
    zwlr_screencopy_manager_v1::ZwlrScreencopyManagerV1,
};
use x11rb::connection::Connection as _;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat, ImageOrder};
use x11rb::rust_connection::RustConnection;

use crate::{Backend, Capturer, Frame, pack_rows};

// ---------------------------------------------------------------- X11

/// X11 `GetImage` da janela raiz (todos os monitores da tela X).
pub struct X11Capturer {
    conn: RustConnection,
    root: u32,
    display: String,
}

impl X11Capturer {
    /// Conecta em `$DISPLAY` e confere o formato de pixel (32 bpp, LSB primeiro).
    pub fn new() -> Result<Self> {
        let display = std::env::var("DISPLAY").map_err(|_| anyhow!("DISPLAY nao definido"))?;
        let (conn, screen_num) =
            x11rb::connect(None).with_context(|| format!("conexao X11 em {display} falhou"))?;
        let setup = conn.setup();
        let screen = &setup.roots[screen_num];
        let bpp = setup
            .pixmap_formats
            .iter()
            .find(|f| f.depth == screen.root_depth)
            .map(|f| f.bits_per_pixel)
            .unwrap_or(0);
        if bpp != 32 || setup.image_byte_order != ImageOrder::LSB_FIRST {
            bail!(
                "formato X11 nao suportado (profundidade {}, {bpp} bpp, ordem {:?})",
                screen.root_depth,
                setup.image_byte_order
            );
        }
        let root = screen.root;
        Ok(Self {
            conn,
            root,
            display,
        })
    }
}

impl Capturer for X11Capturer {
    fn backend(&self) -> Backend {
        Backend::X11
    }

    fn describe(&self) -> String {
        format!("X11 GetImage da raiz em {}", self.display)
    }

    fn capture(&mut self, _timeout: Duration) -> Result<Option<Frame>> {
        let geo = self.conn.get_geometry(self.root)?.reply()?;
        let (w, h) = (geo.width, geo.height);
        let img = self
            .conn
            .get_image(ImageFormat::Z_PIXMAP, self.root, 0, 0, w, h, !0)?
            .reply()
            .context("GetImage falhou")?;
        let stride = w as usize * 4;
        Ok(Some(Frame {
            width: u32::from(w),
            height: u32::from(h),
            bgra: pack_rows(&img.data, stride, w as usize, h as usize)?,
        }))
    }
}

// ---------------------------------------------------------------- Wayland

#[derive(Default)]
struct WlState {
    spec: Option<(wl_shm::Format, u32, u32, u32)>,
    buffer_done: bool,
    y_invert: bool,
    ready: bool,
    failed: bool,
}

impl Dispatch<wl_registry::WlRegistry, GlobalListContents> for WlState {
    fn event(
        _: &mut Self,
        _: &wl_registry::WlRegistry,
        _: wl_registry::Event,
        _: &GlobalListContents,
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
    }
}

macro_rules! ignore_events {
    ($($iface:ty),*) => {$(
        impl Dispatch<$iface, ()> for WlState {
            fn event(
                _: &mut Self,
                _: &$iface,
                _: <$iface as Proxy>::Event,
                _: &(),
                _: &Connection,
                _: &QueueHandle<Self>,
            ) {
            }
        }
    )*};
}

ignore_events!(
    wl_shm::WlShm,
    wl_output::WlOutput,
    wl_shm_pool::WlShmPool,
    wl_buffer::WlBuffer,
    ZwlrScreencopyManagerV1
);

impl Dispatch<ZwlrScreencopyFrameV1, ()> for WlState {
    fn event(
        state: &mut Self,
        _: &ZwlrScreencopyFrameV1,
        event: zwlr_screencopy_frame_v1::Event,
        _: &(),
        _: &Connection,
        _: &QueueHandle<Self>,
    ) {
        use zwlr_screencopy_frame_v1::Event;
        match event {
            Event::Buffer {
                format: WEnum::Value(format),
                width,
                height,
                stride,
            } if matches!(format, wl_shm::Format::Argb8888 | wl_shm::Format::Xrgb8888) => {
                state.spec.get_or_insert((format, width, height, stride));
            }
            Event::BufferDone => state.buffer_done = true,
            Event::Flags {
                flags: WEnum::Value(flags),
            } => {
                state.y_invert = flags.contains(zwlr_screencopy_frame_v1::Flags::YInvert);
            }
            Event::Ready { .. } => state.ready = true,
            Event::Failed => state.failed = true,
            _ => {}
        }
    }
}

/// Wayland `zwlr_screencopy_manager_v1` (compositores wlroots).
pub struct WlrCapturer {
    _conn: Connection,
    queue: EventQueue<WlState>,
    shm: wl_shm::WlShm,
    manager: ZwlrScreencopyManagerV1,
    output: wl_output::WlOutput,
    monitor: u32,
}

impl WlrCapturer {
    /// Conecta em `$WAYLAND_DISPLAY` e liga o gerenciador de screencopy.
    pub fn new(monitor: u32) -> Result<Self> {
        if std::env::var_os("WAYLAND_DISPLAY").is_none() {
            bail!("WAYLAND_DISPLAY nao definido");
        }
        let conn = Connection::connect_to_env().context("conexao Wayland falhou")?;
        let (globals, queue) =
            registry_queue_init::<WlState>(&conn).context("registro Wayland falhou")?;
        let qh = queue.handle();
        let manager: ZwlrScreencopyManagerV1 = globals.bind(&qh, 1..=3, ()).map_err(|_| {
            anyhow!(
                "compositor sem zwlr_screencopy_manager_v1 (GNOME/KDE exigem o portal ScreenCast/PipeWire, ainda pendente)"
            )
        })?;
        let shm: wl_shm::WlShm = globals.bind(&qh, 1..=1, ()).context("sem wl_shm")?;
        let mut outputs: Vec<_> = globals
            .contents()
            .clone_list()
            .into_iter()
            .filter(|g| g.interface == wl_output::WlOutput::interface().name)
            .collect();
        outputs.sort_by_key(|g| g.name);
        let g = outputs
            .get(monitor as usize)
            .ok_or_else(|| anyhow!("monitor {monitor} nao existe ({} saida(s))", outputs.len()))?;
        let output: wl_output::WlOutput =
            globals.registry().bind(g.name, g.version.min(4), &qh, ());
        Ok(Self {
            _conn: conn,
            queue,
            shm,
            manager,
            output,
            monitor,
        })
    }

    fn dispatch_until(&mut self, st: &mut WlState, done: impl Fn(&WlState) -> bool) -> Result<()> {
        while !done(st) && !st.failed {
            self.queue
                .blocking_dispatch(st)
                .context("despacho Wayland falhou")?;
        }
        if st.failed {
            bail!("compositor recusou a captura (screencopy failed)");
        }
        Ok(())
    }
}

impl Capturer for WlrCapturer {
    fn backend(&self) -> Backend {
        Backend::WlrScreencopy
    }

    fn describe(&self) -> String {
        format!(
            "Wayland wlr-screencopy v{}, monitor {}",
            self.manager.version(),
            self.monitor
        )
    }

    fn capture(&mut self, _timeout: Duration) -> Result<Option<Frame>> {
        let qh = self.queue.handle();
        let v3 = self.manager.version() >= 3;
        let mut st = WlState::default();
        let frame = self.manager.capture_output(0, &self.output, &qh, ());
        let result = (|| {
            self.dispatch_until(&mut st, |s| s.spec.is_some() && (!v3 || s.buffer_done))?;
            let (format, w, h, stride) = st
                .spec
                .ok_or_else(|| anyhow!("compositor nao ofereceu buffer shm ARGB/XRGB8888"))?;
            let size = stride as usize * h as usize;
            let fd = rustix::fs::memfd_create("farol-screencopy", rustix::fs::MemfdFlags::CLOEXEC)
                .context("memfd_create")?;
            rustix::fs::ftruncate(&fd, size as u64).context("ftruncate")?;
            let pool = self.shm.create_pool(fd.as_fd(), size as i32, &qh, ());
            let buffer = pool.create_buffer(0, w as i32, h as i32, stride as i32, format, &qh, ());
            frame.copy(&buffer);
            let waited = self.dispatch_until(&mut st, |s| s.ready);
            buffer.destroy();
            pool.destroy();
            waited?;
            let mut data = vec![0u8; size];
            std::fs::File::from(fd)
                .read_exact_at(&mut data, 0)
                .context("leitura do buffer shm")?;
            let mut bgra = pack_rows(&data, stride as usize, w as usize, h as usize)?;
            if st.y_invert {
                let row = w as usize * 4;
                let flipped: Vec<u8> = bgra.chunks_exact(row).rev().flatten().copied().collect();
                bgra = flipped;
            }
            Ok(Some(Frame {
                width: w,
                height: h,
                bgra,
            }))
        })();
        frame.destroy();
        result
    }
}
