//! Drawing of the replay screen.

use crate::data::{Kind, Run};
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::Marker;
use ratatui::text::{Line as TLine, Span};
use ratatui::widgets::canvas::{Canvas, Line, Points};
use ratatui::widgets::{Block, Borders, Paragraph};
use ratatui::Frame;

pub struct View {
    pub a: Run,
    pub b: Option<Run>,
    pub t: f64,
    pub speed: f64,
    pub paused: bool,
    pub ascii: bool,
}

const FLOW_COLORS: [Color; 3] = [Color::Yellow, Color::LightGreen, Color::Rgb(255, 150, 40)];
const SPARK: [char; 8] = ['▁', '▂', '▃', '▄', '▅', '▆', '▇', '█'];

fn flow_color(i: usize) -> Color {
    FLOW_COLORS[i % FLOW_COLORS.len()]
}

fn flow_index(run: &Run, flow: u32) -> usize {
    run.flows.iter().position(|f| f.0 == flow).unwrap_or(0)
}

pub fn draw(f: &mut Frame, v: &View) {
    let area = f.area();
    if area.width < 50 || area.height < 14 {
        let msg = format!("terminal too small ({}x{}), need >= 50x14", area.width, area.height);
        f.render_widget(Paragraph::new(msg), area);
        return;
    }
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Min(5), Constraint::Length(1)])
        .split(area);
    f.render_widget(Paragraph::new(header(v)), rows[0]);
    f.render_widget(
        Paragraph::new(" space pause | <-/-> seek 5s | +/- speed | r restart | q quit")
            .style(Style::default().fg(Color::DarkGray)),
        rows[2],
    );
    match &v.b {
        None => draw_single(f, rows[1], v),
        Some(b) => draw_compare(f, rows[1], v, b),
    }
}

fn header(v: &View) -> TLine<'static> {
    let r = &v.a;
    let mob = if r.mobile { format!("{} m/s", r.speed) } else { "static".into() };
    let mut s = format!(
        " {} | crypto {} | attack {} | {} | trust {} | seed {} | t = {:+.1} s / {:.0} s | x{}",
        r.id,
        r.crypto,
        r.attack,
        mob,
        if r.trust_on { "on" } else { "off" },
        r.seed,
        v.t,
        r.duration,
        v.speed
    );
    if v.b.is_some() {
        s = format!(" COMPARE | attack {} | {} | seed {} | t = {:+.1} s / {:.0} s | x{}", r.attack, mob, r.seed, v.t, r.duration, v.speed);
    }
    let mut spans = vec![Span::styled(s, Style::default().add_modifier(Modifier::BOLD))];
    if r.gcs_isolated(v.t) {
        spans.push(Span::styled("  GCS isolated", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
    }
    if v.paused {
        spans.push(Span::styled("  PAUSED", Style::default().fg(Color::Black).bg(Color::Yellow)));
    }
    TLine::from(spans)
}

fn draw_single(f: &mut Frame, area: Rect, v: &View) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);
    draw_map(f, cols[0], v, &v.a, " Map ");
    let nflow = v.a.flows.len() as u16;
    let right = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Percentage(40), Constraint::Length(nflow + 3), Constraint::Min(3)])
        .split(cols[1]);
    draw_trust(f, right[0], v, &v.a);
    draw_delivery(f, right[1], v, &v.a);
    draw_log(f, right[2], v, &v.a);
}

fn draw_compare(f: &mut Frame, area: Rect, v: &View, b: &Run) {
    let bottom_h = if area.height >= 28 { 9 } else { 0 };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(5), Constraint::Length(bottom_h)])
        .split(area);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
        .split(rows[0]);
    for (col, run, tag) in [(cols[0], &v.a, "A"), (cols[1], b, "B")] {
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(2), Constraint::Min(3)])
            .split(col);
        let st = run.delivery(v.t);
        let all = st.last().unwrap();
        let np = run.flows_no_path(v.t);
        let npt = if np.is_empty() {
            String::new()
        } else {
            format!(" | no path: {}", np.iter().map(|f| format!("F{f}")).collect::<Vec<_>>().join(","))
        };
        let title = format!(
            "{tag}: {} trust {} | PDR 5s {:>3.0}% cum {:>3.0}%{npt}",
            run.id,
            if run.trust_on { "ON" } else { "OFF" },
            all.win * 100.0,
            all.cum * 100.0
        );
        let legend = col.width >= 60;
        let bar_w = (col.width as usize).saturating_sub(if legend { 30 } else { 8 });
        let mut l2 = vec![
            Span::raw(" "),
            Span::styled(bar(all.win, bar_w), Style::default().fg(pdr_color(all.win))),
        ];
        if legend {
            l2.extend([
                Span::raw("  "),
                Span::styled("█", Style::default().fg(Color::Green)),
                Span::raw("≥80% "),
                Span::styled("█", Style::default().fg(Color::Yellow)),
                Span::raw("50-80% "),
                Span::styled("█", Style::default().fg(Color::Red)),
                Span::raw("<50%"),
            ]);
        }
        let l2 = TLine::from(l2);
        f.render_widget(Paragraph::new(vec![TLine::from(title), l2]).style(Style::default().add_modifier(Modifier::BOLD)), parts[0]);
        draw_map(f, parts[1], v, run, "");
    }
    if bottom_h > 0 {
        let c = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(45), Constraint::Percentage(55)])
            .split(rows[1]);
        draw_trust(f, c[0], v, b);
        draw_log(f, c[1], v, b);
    }
}

fn pdr_color(p: f64) -> Color {
    if p >= 0.8 {
        Color::Green
    } else if p >= 0.5 {
        Color::Yellow
    } else {
        Color::Red
    }
}

fn bar(p: f64, w: usize) -> String {
    let n = ((p.clamp(0.0, 1.0)) * w as f64).round() as usize;
    format!("{}{}", "█".repeat(n.min(w)), "░".repeat(w - n.min(w)))
}

fn draw_map(f: &mut Frame, area: Rect, v: &View, r: &Run, title: &str) {
    let t = v.t;
    let sp = v.speed.max(0.25);
    let n = r.names.len();
    let pos: Vec<[f64; 3]> = (0..n).map(|i| r.pos(i, t)).collect();
    let bl = r.blacklisted(t);
    let isolated = r.gcs_isolated(t);
    let b = r.bounds;
    let inner_w = area.width.saturating_sub(2).max(1) as f64;
    let inner_h = area.height.saturating_sub(2).max(1) as f64;
    let (ux, uy) = ((b[1] - b[0]) / (inner_w * 2.0), (b[3] - b[2]) / (inner_h * 4.0));

    // time windows (wall-time animations expressed in sim seconds)
    let w_hop = 0.25 * sp;
    let w_fx = 0.5 * sp;
    let hops = r.hops_in(t - w_hop, t);
    let hops = &hops[hops.len().saturating_sub(300)..];
    let drops = r.drops_in(t - w_fx, t);
    let forged = r.forged_in(t - w_fx, t);
    let bls: Vec<_> = r.bl_in(t - w_fx, t).iter().filter(|e| e.on).collect();

    let mut block = Block::default().borders(Borders::ALL).style(Style::default().fg(Color::DarkGray));
    if !title.is_empty() {
        block = block.title(title);
    }
    let canvas = Canvas::default()
        .block(block)
        .marker(Marker::Braille)
        .x_bounds([b[0], b[1]])
        .y_bounds([b[2], b[3]])
        .paint(|ctx| {
            // links in range
            for i in 0..n {
                for j in (i + 1)..n {
                    let d = ((pos[i][0] - pos[j][0]).powi(2) + (pos[i][1] - pos[j][1]).powi(2) + (pos[i][2] - pos[j][2]).powi(2)).sqrt();
                    if d <= r.range {
                        ctx.draw(&Line { x1: pos[i][0], y1: pos[i][1], x2: pos[j][0], y2: pos[j][1], color: Color::Rgb(70, 70, 70) });
                    }
                }
            }
            for fg in forged {
                ctx.draw(&Line { x1: pos[fg.from][0], y1: pos[fg.from][1], x2: pos[fg.to][0], y2: pos[fg.to][1], color: Color::Red });
            }
            for e in &bls {
                ctx.draw(&Line { x1: pos[e.obs][0], y1: pos[e.obs][1], x2: pos[e.target][0], y2: pos[e.target][1], color: Color::Red });
            }
            ctx.layer();
            // packet dots
            for (fi, _) in r.flows.iter().enumerate() {
                let mut pts: Vec<(f64, f64)> = Vec::new();
                for h in hops.iter().filter(|h| flow_index(r, h.flow) == fi) {
                    let p = ((t - h.t) / w_hop).clamp(0.0, 1.0);
                    let x = pos[h.tx][0] + (pos[h.rx][0] - pos[h.tx][0]) * p;
                    let y = pos[h.tx][1] + (pos[h.rx][1] - pos[h.tx][1]) * p;
                    for (dx, dy) in [(0.0, 0.0), (ux, 0.0), (0.0, uy), (ux, uy), (0.0, 2.0 * uy), (ux, 2.0 * uy)] {
                        pts.push((x + dx, y + dy));
                    }
                }
                ctx.draw(&Points { coords: &pts, color: flow_color(fi) });
            }
            ctx.layer();
            // nodes
            for i in 0..n {
                let is_att = Some(i) == r.attacker;
                let color = if bl[i] {
                    Color::Red
                } else if is_att {
                    Color::Magenta
                } else if r.names[i] == "gcs" {
                    Color::White
                } else {
                    Color::Cyan
                };
                let mut lab = r.label(i);
                if is_att {
                    lab.push(if v.ascii { '!' } else { '☠' });
                }
                ctx.print(pos[i][0], pos[i][1], Span::styled(lab, Style::default().fg(color).add_modifier(Modifier::BOLD)));
            }
            if isolated {
                if let Some(g) = r.names.iter().position(|x| x == "gcs") {
                    ctx.print(pos[g][0] + 3.0 * ux, pos[g][1] - 4.0 * uy, Span::styled("GCS isolated", Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD)));
                }
            }
            if let Some(a) = r.attacker {
                if !drops.is_empty() {
                    let x = if v.ascii { "x" } else { "✗" };
                    ctx.print(pos[a][0] + 3.0 * ux, pos[a][1] + 4.0 * uy, Span::styled(x, Style::default().fg(Color::Red).add_modifier(Modifier::BOLD)));
                }
            }
        });
    f.render_widget(canvas, area);
}

fn obs_label(r: &Run, i: usize) -> String {
    r.label(i)
}

fn draw_trust(f: &mut Frame, area: Rect, v: &View, r: &Run) {
    let block = Block::default().borders(Borders::ALL).title(format!(" Trust (theta {:.2}) ", r.theta));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let rows = r.trust_rows(v.t, inner.height as usize);
    let mut lines = Vec::new();
    if !r.trust_on {
        lines.push(TLine::styled("trust watchdog off in this run", Style::default().fg(Color::DarkGray)));
    } else if rows.is_empty() {
        lines.push(TLine::styled("no low-trust pairs yet", Style::default().fg(Color::DarkGray)));
    }
    for row in rows {
        let spark: String = row
            .spark
            .iter()
            .map(|s| match s {
                None => ' ',
                Some(x) => SPARK[((x.clamp(0.0, 1.0) * 7.0).round() as usize).min(7)],
            })
            .collect();
        let col = if row.cur >= 0.6 {
            Color::Green
        } else if row.cur >= r.theta {
            Color::Yellow
        } else {
            Color::Red
        };
        let mut spans = vec![
            Span::raw(format!("{:>3} → {:<3} ", obs_label(r, row.obs), obs_label(r, row.nbr))),
            Span::styled(spark, Style::default().fg(Color::Gray)),
            Span::raw(" "),
            Span::styled(format!("{:.2}", row.cur), Style::default().fg(col).add_modifier(Modifier::BOLD)),
        ];
        if row.bl {
            spans.push(Span::styled(" BL", Style::default().fg(Color::White).bg(Color::Red)));
        }
        lines.push(TLine::from(spans));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_delivery(f: &mut Frame, area: Rect, v: &View, r: &Run) {
    let block = Block::default().borders(Borders::ALL).title(TLine::from(vec![
        Span::raw(" Delivery (5s | cum) "),
        Span::styled("█", Style::default().fg(Color::Green)),
        Span::raw("≥80% "),
        Span::styled("█", Style::default().fg(Color::Yellow)),
        Span::raw("50-80% "),
        Span::styled("█", Style::default().fg(Color::Red)),
        Span::raw("<50% "),
    ]));
    let inner = block.inner(area);
    f.render_widget(block, area);
    let bw = (inner.width as usize).saturating_sub(31).min(30);
    let mut lines = Vec::new();
    let nopath = r.flows_no_path(v.t);
    for (i, s) in r.delivery(v.t).iter().enumerate() {
        let (tag, color) = if s.flow == 0 {
            ("all ".to_string(), Color::White)
        } else {
            (format!("F{} {:<4}", s.flow, s.src), flow_color(i))
        };
        lines.push(TLine::from(vec![
            Span::styled(format!("{:<8}", tag.trim_end()), Style::default().fg(color)),
            Span::styled(bar(s.win, bw), Style::default().fg(pdr_color(s.win))),
            Span::raw(format!(" {:>3.0}% | {:>3.0}%", s.win * 100.0, s.cum * 100.0)),
            if nopath.contains(&s.flow) {
                Span::styled(" no path", Style::default().fg(Color::Yellow).add_modifier(Modifier::DIM))
            } else {
                Span::raw("")
            },
        ]));
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_log(f: &mut Frame, area: Rect, v: &View, r: &Run) {
    let block = Block::default().borders(Borders::ALL).title(" Events ");
    let inner = block.inner(area);
    f.render_widget(block, area);
    let lines: Vec<TLine> = r
        .log_at(v.t, inner.height as usize)
        .into_iter()
        .map(|l| {
            let color = match l.kind {
                Kind::Forged => Color::Red,
                Kind::Blacklist => Color::LightRed,
                Kind::Unblacklist => Color::Green,
                Kind::Alarm => Color::Yellow,
                Kind::Route => Color::DarkGray,
                Kind::LinkBreak => Color::Rgb(200, 140, 40),
            };
            let mut st = Style::default().fg(color);
            if l.kind == Kind::Blacklist {
                st = st.add_modifier(Modifier::BOLD);
            }
            let cnt = if l.count > 1 { format!(" x{}", l.count) } else { String::new() };
            TLine::styled(format!("t={:+.1} {}{}", l.t, l.text, cnt), st)
        })
        .collect();
    f.render_widget(Paragraph::new(lines), inner);
}
