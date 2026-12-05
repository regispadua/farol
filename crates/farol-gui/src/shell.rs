//! Janela nativa: winit + glutin (OpenGL) + egui_glow, sem eframe (o eframe
//! liga a area de transferencia do egui-winit, que traz dependencia com
//! licenca fora do `deny.toml`). Baseado no exemplo `pure_glow` do egui_glow.

#![allow(unsafe_code)]

use std::num::NonZeroU32;
use std::sync::Arc;

use anyhow::{Context, Result, anyhow};
use egui_winit::winit;
use winit::raw_window_handle::HasWindowHandle as _;

/// O que a janela hospeda.
pub trait GuiApp {
    /// Uma vez, com o contexto pronto (fontes, acordador do motor).
    fn setup(&mut self, ctx: &egui::Context) -> Result<()>;
    /// Desenha um quadro.
    fn ui(&mut self, ctx: &egui::Context);
    /// O usuario fechou a janela.
    fn on_close(&mut self) {}
    /// A aplicacao pediu para fechar.
    fn wants_close(&self) -> bool {
        false
    }
}

/// Opcoes da janela.
#[derive(Debug, Clone)]
pub struct WindowOptions {
    /// Titulo.
    pub title: String,
    /// Tamanho inicial (pontos).
    pub size: (f64, f64),
    /// Tamanho minimo (pontos); `None` usa o do sistema.
    pub min_size: Option<(f64, f64)>,
    /// Sempre no topo (dialogo de aceite).
    pub always_on_top: bool,
    /// Redimensionavel.
    pub resizable: bool,
}

struct GlWindow {
    window: winit::window::Window,
    context: glutin::context::PossiblyCurrentContext,
    display: glutin::display::Display,
    surface: glutin::surface::Surface<glutin::surface::WindowSurface>,
}

impl GlWindow {
    fn new(event_loop: &winit::event_loop::ActiveEventLoop, opts: &WindowOptions) -> Result<Self> {
        use glutin::context::NotCurrentGlContext as _;
        use glutin::display::{GetGlDisplay as _, GlDisplay as _};
        use glutin::prelude::GlSurface as _;

        let mut attrs = winit::window::WindowAttributes::default()
            .with_resizable(opts.resizable)
            .with_inner_size(winit::dpi::LogicalSize::new(opts.size.0, opts.size.1))
            .with_title(&opts.title)
            .with_visible(false);
        if let Some((mw, mh)) = opts.min_size {
            attrs = attrs.with_min_inner_size(winit::dpi::LogicalSize::new(mw, mh));
        }
        if opts.always_on_top {
            attrs = attrs.with_window_level(winit::window::WindowLevel::AlwaysOnTop);
        }
        let template = glutin::config::ConfigTemplateBuilder::new()
            .prefer_hardware_accelerated(None)
            .with_depth_size(0)
            .with_stencil_size(0)
            .with_transparency(false);
        let (window, config) = glutin_winit::DisplayBuilder::new()
            .with_preference(glutin_winit::ApiPreference::FallbackEgl)
            .with_window_attributes(Some(attrs.clone()))
            .build(event_loop, template, |mut it| {
                it.next().expect("configuracao OpenGL")
            })
            .map_err(|e| anyhow!("OpenGL indisponivel: {e}"))?;
        let display = config.display();
        let raw = window
            .as_ref()
            .and_then(|w| w.window_handle().ok().map(|h| h.as_raw()));
        let ctx_attrs = glutin::context::ContextAttributesBuilder::new().build(raw);
        let gles_attrs = glutin::context::ContextAttributesBuilder::new()
            .with_context_api(glutin::context::ContextApi::Gles(None))
            .build(raw);
        // SAFETY: display e configuracao vem do mesmo DisplayBuilder.
        let not_current = unsafe {
            display
                .create_context(&config, &ctx_attrs)
                .or_else(|_| display.create_context(&config, &gles_attrs))
        }
        .context("contexto OpenGL")?;
        let window = match window {
            Some(w) => w,
            None => glutin_winit::finalize_window(event_loop, attrs, &config).context("janela")?,
        };
        let (w, h): (u32, u32) = window.inner_size().into();
        let surface_attrs =
            glutin::surface::SurfaceAttributesBuilder::<glutin::surface::WindowSurface>::new()
                .build(
                    window.window_handle().context("handle")?.as_raw(),
                    NonZeroU32::new(w).unwrap_or(NonZeroU32::MIN),
                    NonZeroU32::new(h).unwrap_or(NonZeroU32::MIN),
                );
        // SAFETY: handle da janela viva acima.
        let surface = unsafe { display.create_window_surface(&config, &surface_attrs) }
            .context("superficie OpenGL")?;
        let context = not_current.make_current(&surface).context("make_current")?;
        let _ = surface.set_swap_interval(
            &context,
            glutin::surface::SwapInterval::Wait(NonZeroU32::MIN),
        );
        Ok(Self {
            window,
            context,
            display,
            surface,
        })
    }

    fn resize(&self, size: winit::dpi::PhysicalSize<u32>) {
        use glutin::surface::GlSurface as _;
        if let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) {
            self.surface.resize(&self.context, w, h);
        }
    }

    fn swap(&self) {
        use glutin::surface::GlSurface as _;
        let _ = self.surface.swap_buffers(&self.context);
    }
}

enum UserEvent {
    Redraw(std::time::Duration),
}

struct Runner<A: GuiApp> {
    app: A,
    opts: WindowOptions,
    proxy: winit::event_loop::EventLoopProxy<UserEvent>,
    gl_window: Option<GlWindow>,
    gl: Option<Arc<glow::Context>>,
    egui_glow: Option<egui_glow::EguiGlow>,
    repaint_delay: std::time::Duration,
    error: Option<anyhow::Error>,
}

impl<A: GuiApp> Runner<A> {
    fn init(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) -> Result<()> {
        let gl_window = GlWindow::new(event_loop, &self.opts)?;
        // SAFETY: contexto corrente nesta thread.
        let gl = Arc::new(unsafe {
            glow::Context::from_loader_function(|s| {
                use glutin::display::GlDisplay as _;
                let s = std::ffi::CString::new(s).expect("nome GL");
                gl_window.display.get_proc_address(&s)
            })
        });
        let egui_glow = egui_glow::EguiGlow::new(event_loop, gl.clone(), None, None, true);
        let proxy = egui::mutex::Mutex::new(self.proxy.clone());
        egui_glow
            .egui_ctx
            .set_request_repaint_callback(move |info| {
                let _ = proxy.lock().send_event(UserEvent::Redraw(info.delay));
            });
        self.app.setup(&egui_glow.egui_ctx)?;
        gl_window.window.set_visible(true);
        gl_window.window.focus_window();
        self.gl_window = Some(gl_window);
        self.gl = Some(gl);
        self.egui_glow = Some(egui_glow);
        Ok(())
    }

    fn redraw(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        let (Some(win), Some(gl), Some(eg)) = (&self.gl_window, &self.gl, &mut self.egui_glow)
        else {
            return;
        };
        let app = &mut self.app;
        eg.run(&win.window, |ctx| app.ui(ctx));
        if app.wants_close() {
            event_loop.exit();
            return;
        }
        event_loop.set_control_flow(if self.repaint_delay.is_zero() {
            win.window.request_redraw();
            winit::event_loop::ControlFlow::Poll
        } else if let Some(t) = std::time::Instant::now().checked_add(self.repaint_delay) {
            winit::event_loop::ControlFlow::WaitUntil(t)
        } else {
            winit::event_loop::ControlFlow::Wait
        });
        // SAFETY: contexto GL corrente.
        unsafe {
            use glow::HasContext as _;
            gl.clear_color(0.08, 0.08, 0.09, 1.0);
            gl.clear(glow::COLOR_BUFFER_BIT);
        }
        eg.paint(&win.window);
        win.swap();
    }
}

impl<A: GuiApp> winit::application::ApplicationHandler<UserEvent> for Runner<A> {
    fn resumed(&mut self, event_loop: &winit::event_loop::ActiveEventLoop) {
        if self.gl_window.is_some() {
            return;
        }
        if let Err(e) = self.init(event_loop) {
            self.error = Some(e);
            event_loop.exit();
        }
    }

    fn window_event(
        &mut self,
        event_loop: &winit::event_loop::ActiveEventLoop,
        _id: winit::window::WindowId,
        event: winit::event::WindowEvent,
    ) {
        use winit::event::WindowEvent;
        match &event {
            WindowEvent::CloseRequested | WindowEvent::Destroyed => {
                self.app.on_close();
                event_loop.exit();
                return;
            }
            WindowEvent::RedrawRequested => {
                self.redraw(event_loop);
                return;
            }
            WindowEvent::Resized(size) => {
                if let Some(w) = &self.gl_window {
                    w.resize(*size);
                }
            }
            _ => {}
        }
        if let (Some(win), Some(eg)) = (&self.gl_window, &mut self.egui_glow)
            && eg.on_window_event(&win.window, &event).repaint
        {
            win.window.request_redraw();
        }
    }

    fn user_event(&mut self, _el: &winit::event_loop::ActiveEventLoop, event: UserEvent) {
        let UserEvent::Redraw(delay) = event;
        self.repaint_delay = delay;
        if delay.is_zero()
            && let Some(w) = &self.gl_window
        {
            w.window.request_redraw();
        }
    }

    fn new_events(
        &mut self,
        _el: &winit::event_loop::ActiveEventLoop,
        cause: winit::event::StartCause,
    ) {
        if let winit::event::StartCause::ResumeTimeReached { .. } = cause
            && let Some(w) = &self.gl_window
        {
            w.window.request_redraw();
        }
    }

    fn exiting(&mut self, _el: &winit::event_loop::ActiveEventLoop) {
        if let Some(eg) = &mut self.egui_glow {
            eg.destroy();
        }
    }
}

/// Abre a janela e roda ate fechar; devolve a aplicacao (com o estado final).
pub fn run<A: GuiApp>(opts: WindowOptions, app: A) -> Result<A> {
    let event_loop = winit::event_loop::EventLoop::<UserEvent>::with_user_event()
        .build()
        .map_err(|e| anyhow!("sem ambiente grafico: {e}"))?;
    let mut runner = Runner {
        app,
        opts,
        proxy: event_loop.create_proxy(),
        gl_window: None,
        gl: None,
        egui_glow: None,
        repaint_delay: std::time::Duration::MAX,
        error: None,
    };
    event_loop
        .run_app(&mut runner)
        .map_err(|e| anyhow!("janela: {e}"))?;
    if let Some(e) = runner.error {
        return Err(e);
    }
    Ok(runner.app)
}
