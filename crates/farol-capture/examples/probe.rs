//! Diagnostico: `cargo run -p farol-capture --example probe -- [backend] [quadros] [monitor]`.
//! Mostra o backend aberto, as tentativas que falharam e o brilho medio de cada
//! quadro (0 = preto). Nao grava imagem nenhuma.

use std::time::{Duration, Instant};

use farol_capture::{Backend, CaptureOptions};

fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let backend: Backend = args.next().as_deref().unwrap_or("auto").parse()?;
    let frames: u32 = args.next().as_deref().unwrap_or("5").parse()?;
    let monitor: u32 = args.next().as_deref().unwrap_or("0").parse()?;
    let opened = farol_capture::open(&CaptureOptions {
        backend,
        monitor,
        ..CaptureOptions::default()
    })?;
    for note in &opened.notes {
        println!("indisponivel: {note}");
    }
    let mut cap = opened.capturer;
    println!("aberto: {}", cap.describe());
    let start = Instant::now();
    let mut got = 0;
    while got < frames && start.elapsed() < Duration::from_secs(10) {
        match cap.capture(Duration::from_millis(200))? {
            Some(f) => {
                got += 1;
                let sum: u64 = f
                    .bgra
                    .as_chunks::<4>()
                    .0
                    .iter()
                    .map(|p| u64::from(p[0]) + u64::from(p[1]) + u64::from(p[2]))
                    .sum();
                let mean = sum as f64 / (f.width as f64 * f.height as f64 * 3.0);
                println!(
                    "quadro {got}: {}x{} brilho medio {mean:.1} ({} ms)",
                    f.width,
                    f.height,
                    start.elapsed().as_millis()
                );
            }
            None => println!("sem mudanca ({} ms)", start.elapsed().as_millis()),
        }
    }
    Ok(())
}
