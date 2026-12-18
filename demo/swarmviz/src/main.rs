mod data;
mod ui;

use anyhow::{bail, Result};
use clap::Parser;
use crossterm::event::{self, Event, KeyCode, KeyEventKind};
use data::Run;
use ratatui::backend::TestBackend;
use ratatui::Terminal;
use std::path::PathBuf;
use std::time::{Duration, Instant};
use ui::View;

const SPEEDS: [f64; 7] = [0.25, 0.5, 1.0, 2.0, 4.0, 8.0, 16.0];

#[derive(Parser)]
#[command(about = "Replay one UAV-swarm sinkhole emulation run in the terminal")]
struct Args {
    /// Run directory (e.g. results/matrix/m_none_black_s0_r1_ton)
    run: PathBuf,
    /// Second run shown side by side (same clock)
    #[arg(long)]
    compare: Option<PathBuf>,
    /// Playback speed multiplier
    #[arg(long, default_value_t = 1.0)]
    speed: f64,
    /// Start time in sim seconds relative to traffic start
    #[arg(long, allow_hyphen_values = true)]
    start: Option<f64>,
    /// Render one frame at this sim time as plain text and exit
    #[arg(long, allow_hyphen_values = true)]
    dump_at: Option<f64>,
    #[arg(long, default_value_t = 120)]
    width: u16,
    #[arg(long, default_value_t = 34)]
    height: u16,
    /// Use ASCII markers instead of the skull and cross glyphs
    #[arg(long)]
    ascii: bool,
}

fn dump(v: &View, w: u16, h: u16) -> Result<()> {
    let mut term = Terminal::new(TestBackend::new(w, h))?;
    term.draw(|f| ui::draw(f, v))?;
    let buf = term.backend().buffer();
    for y in 0..buf.area.height {
        let mut line = String::new();
        for x in 0..buf.area.width {
            line.push_str(buf[(x, y)].symbol());
        }
        println!("{}", line.trim_end());
    }
    Ok(())
}

fn main() -> Result<()> {
    let args = Args::parse();
    let a = Run::load(&args.run)?;
    let b = match &args.compare {
        Some(p) => Some(Run::load(p)?),
        None => None,
    };
    if args.speed.is_nan() || args.speed <= 0.0 {
        bail!("--speed must be positive");
    }
    let (lo, hi) = (a.sim_start(), a.sim_end());
    let mut v = View { a, b, t: lo, speed: args.speed, paused: false, ascii: args.ascii };
    if let Some(s) = args.start {
        v.t = s.clamp(lo, hi);
    }
    if let Some(t) = args.dump_at {
        v.t = t.clamp(lo, hi);
        return dump(&v, args.width, args.height);
    }
    let start_t = v.t;

    let mut term = ratatui::init(); // installs a panic hook that restores the terminal
    let res = (|| -> Result<()> {
        let mut last = Instant::now();
        loop {
            term.draw(|f| ui::draw(f, &v))?;
            if event::poll(Duration::from_millis(33))? {
                if let Event::Key(k) = event::read()? {
                    if k.kind == KeyEventKind::Press {
                        match k.code {
                            KeyCode::Char('q') | KeyCode::Esc => return Ok(()),
                            KeyCode::Char(' ') => v.paused = !v.paused,
                            KeyCode::Right => v.t = (v.t + 5.0).min(hi),
                            KeyCode::Left => v.t = (v.t - 5.0).max(lo),
                            KeyCode::Char('+') | KeyCode::Char('=') => {
                                v.speed = SPEEDS.iter().copied().find(|s| *s > v.speed + 1e-9).unwrap_or(16.0)
                            }
                            KeyCode::Char('-') | KeyCode::Char('_') => {
                                v.speed = SPEEDS.iter().rev().copied().find(|s| *s < v.speed - 1e-9).unwrap_or(0.25)
                            }
                            KeyCode::Char('r') => {
                                v.t = start_t;
                                v.paused = false;
                            }
                            _ => {}
                        }
                    }
                }
            }
            let now = Instant::now();
            let dt = now.duration_since(last).as_secs_f64();
            last = now;
            if !v.paused {
                v.t += dt * v.speed;
                if v.t >= hi {
                    v.t = hi;
                    v.paused = true;
                }
            }
        }
    })();
    ratatui::restore();
    res
}
