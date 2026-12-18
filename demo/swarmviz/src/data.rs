//! Loading of one emulation run and time-indexed state queries.
//! All times are stored as "sim seconds" relative to the traffic start.

use anyhow::{Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::fs;
use std::path::Path;

/// Replay starts this many seconds before traffic start (route warm-up).
pub const PRE_ROLL: f64 = 6.0;

#[derive(Deserialize)]
struct NodeMeta {
    ip: String,
    mac: String,
    pos0: [f64; 3],
}

#[derive(Deserialize)]
struct FlowMeta {
    id: u32,
    src: String,
}

fn d_theta() -> f64 {
    0.4
}
fn d_rate() -> f64 {
    10.0
}

#[derive(Deserialize)]
struct Meta {
    #[serde(default)]
    run_id: String,
    #[serde(default)]
    crypto: String,
    #[serde(default)]
    attack: String,
    #[serde(default)]
    speed: f64,
    #[serde(default)]
    mobility: String,
    #[serde(default)]
    seed: i64,
    #[serde(default)]
    trust: String,
    #[serde(default = "d_theta")]
    trust_theta: f64,
    duration: f64,
    area: f64,
    range_: f64,
    #[serde(default)]
    attacker: String,
    t_traffic: f64,
    #[serde(default = "d_rate")]
    rate: f64,
    #[serde(default)]
    order: Vec<String>,
    nodes: HashMap<String, NodeMeta>,
    #[serde(default)]
    flows: Vec<FlowMeta>,
}

#[derive(Deserialize, Default)]
struct Raw {
    #[serde(default)]
    event: String,
    #[serde(default)]
    t: f64,
    tx: Option<String>,
    rx: Option<String>,
    flow: Option<u32>,
    seq: Option<f64>,
    #[serde(default)]
    retry: bool,
    dst: Option<String>,
    nh: Option<String>,
    hops: Option<u32>,
    to: Option<String>,
    nbr: Option<String>,
    #[serde(rename = "T")]
    tt: Option<f64>,
    node: Option<String>,
}

#[derive(Deserialize)]
struct PosRow {
    t: f64,
    node: String,
    x: f64,
    y: f64,
    z: f64,
}

#[derive(Clone, Copy)]
pub struct Hop {
    pub t: f64,
    pub tx: usize,
    pub rx: usize,
    pub flow: u32,
    pub seq: u64,
}

#[derive(Clone, Copy)]
pub struct Forged {
    pub t: f64,
    pub from: usize,
    pub to: usize,
}

#[derive(Clone, Copy)]
pub struct BlEv {
    pub t: f64,
    pub obs: usize,
    pub target: usize,
    pub on: bool,
}

pub struct TrustSeries {
    pub obs: usize,
    pub nbr: usize,
    pub pts: Vec<(f64, f64)>,
    pub ever_low: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Forged,
    Blacklist,
    Unblacklist,
    Alarm,
    Route,
    LinkBreak,
}

pub struct LogEv {
    pub t: f64,
    pub kind: Kind,
    pub text: String,
    /// Collapse key for repeated forged RREPs: (attacker, target).
    pub key: Option<(usize, usize)>,
}

pub struct LogLine {
    pub t: f64,
    pub kind: Kind,
    pub text: String,
    pub key: Option<(usize, usize)>,
    pub count: usize,
}

pub struct TrustRow {
    pub obs: usize,
    pub nbr: usize,
    pub spark: Vec<Option<f64>>,
    pub cur: f64,
    pub bl: bool,
    pub attacker_pair: bool,
}

pub struct FlowStat {
    pub flow: u32,
    pub src: String,
    pub win: f64,
    pub cum: f64,
}

pub struct Run {
    pub id: String,
    pub crypto: String,
    pub attack: String,
    pub speed: f64,
    pub mobile: bool,
    pub seed: i64,
    pub trust_on: bool,
    pub theta: f64,
    pub duration: f64,
    pub range: f64,
    pub rate: f64,
    pub names: Vec<String>,
    pub attacker: Option<usize>,
    pub flows: Vec<(u32, String)>,
    pub bounds: [f64; 4],
    pos0: Vec<[f64; 3]>,
    tracks: Vec<Vec<(f64, [f64; 3])>>,
    pub hops: Vec<Hop>,
    pub drops: Vec<(f64, u32)>,
    pub forged: Vec<Forged>,
    pub bl: Vec<BlEv>,
    bl_state: HashMap<(usize, usize), Vec<(f64, bool)>>,
    pub trust: Vec<TrustSeries>,
    pub log: Vec<LogEv>,
    recv: Vec<Vec<f64>>,
}

fn read_lines<T: for<'de> Deserialize<'de>>(p: &Path) -> Vec<T> {
    match fs::read_to_string(p) {
        Ok(s) => s.lines().filter_map(|l| serde_json::from_str(l).ok()).collect(),
        Err(_) => Vec::new(),
    }
}

fn by_ip(ip_idx: &HashMap<String, usize>, s: &Option<String>) -> Option<usize> {
    s.as_ref().and_then(|x| ip_idx.get(x).copied())
}

impl Run {
    pub fn sim_start(&self) -> f64 {
        -PRE_ROLL
    }
    pub fn sim_end(&self) -> f64 {
        self.duration + 1.0
    }

    pub fn label(&self, i: usize) -> String {
        let n = &self.names[i];
        match n.strip_prefix("uav") {
            Some(k) => k.to_string(),
            None => n.to_uppercase(),
        }
    }

    pub fn load(dir: &Path) -> Result<Run> {
        let meta: Meta = serde_json::from_str(
            &fs::read_to_string(dir.join("meta.json")).with_context(|| format!("reading {}/meta.json", dir.display()))?,
        )
        .context("parsing meta.json")?;
        let tt = meta.t_traffic;
        let mut names: Vec<String> = meta.order.iter().filter(|n| meta.nodes.contains_key(*n)).cloned().collect();
        if names.is_empty() {
            names = meta.nodes.keys().cloned().collect();
            names.sort();
        }
        let idx: HashMap<&str, usize> = names.iter().enumerate().map(|(i, n)| (n.as_str(), i)).collect();
        let mac_idx: HashMap<String, usize> =
            names.iter().enumerate().map(|(i, n)| (meta.nodes[n].mac.to_lowercase(), i)).collect();
        let ip_idx: HashMap<String, usize> =
            names.iter().enumerate().map(|(i, n)| (meta.nodes[n].ip.clone(), i)).collect();
        let pos0: Vec<[f64; 3]> = names.iter().map(|n| meta.nodes[n].pos0).collect();
        let attacker = idx.get(meta.attacker.as_str()).copied();

        // positions
        let mut tracks: Vec<Vec<(f64, [f64; 3])>> = vec![Vec::new(); names.len()];
        let rows: Vec<PosRow> = read_lines(&dir.join("positions.jsonl"));
        let mobile = !rows.is_empty();
        for r in rows {
            if let Some(&i) = idx.get(r.node.as_str()) {
                tracks[i].push((r.t - tt, [r.x, r.y, r.z]));
            }
        }
        for tr in tracks.iter_mut() {
            tr.sort_by(|a, b| a.0.total_cmp(&b.0));
        }

        // monitor + aodv logs
        let mut hopmap: HashMap<(usize, usize, u32, u64), f64> = HashMap::new();
        let mut forged = Vec::new();
        let mut bl = Vec::new();
        let mut trust_map: HashMap<(usize, usize), Vec<(f64, f64)>> = HashMap::new();
        let mut raw_log: Vec<(f64, Kind, usize, Raw)> = Vec::new();
        for (oi, name) in names.iter().enumerate() {
            for r in read_lines::<Raw>(&dir.join(format!("{name}_mon.jsonl"))) {
                if r.event != "ovh" || r.retry {
                    continue;
                }
                let (Some(tx), Some(rx), Some(f), Some(s)) = (&r.tx, &r.rx, r.flow, r.seq) else { continue };
                let (Some(&a), Some(&b)) = (mac_idx.get(&tx.to_lowercase()), mac_idx.get(&rx.to_lowercase())) else {
                    continue;
                };
                let e = hopmap.entry((a, b, f, s as u64)).or_insert(f64::MAX);
                *e = e.min(r.t - tt);
            }
            let mut evs = read_lines::<Raw>(&dir.join(format!("{name}_aodv.jsonl")));
            evs.sort_by(|a, b| a.t.total_cmp(&b.t));
            let mut last_nh: HashMap<String, String> = HashMap::new();
            for mut r in evs {
                let t = r.t - tt;
                match r.event.as_str() {
                    "forged_rrep" => {
                        if let Some(to) = by_ip(&ip_idx, &r.to) {
                            forged.push(Forged { t, from: oi, to });
                            raw_log.push((t, Kind::Forged, oi, r));
                        }
                    }
                    "blacklist" | "unblacklist" => {
                        if let Some(target) = by_ip(&ip_idx, &r.node) {
                            let on = r.event == "blacklist";
                            bl.push(BlEv { t, obs: oi, target, on });
                            raw_log.push((t, if on { Kind::Blacklist } else { Kind::Unblacklist }, oi, r));
                        }
                    }
                    "trust" => {
                        if let (Some(n), Some(v)) = (by_ip(&ip_idx, &r.nbr), r.tt) {
                            trust_map.entry((oi, n)).or_default().push((t, v));
                        }
                    }
                    "trust_alarm" => raw_log.push((t, Kind::Alarm, oi, r)),
                    "link_break" => raw_log.push((t, Kind::LinkBreak, oi, r)),
                    "route_add" => {
                        if let (Some(d), Some(nh)) = (r.dst.take(), r.nh.take()) {
                            last_nh.insert(d, nh);
                        }
                    }
                    "route_installed" => {
                        r.nh = r.dst.as_ref().and_then(|d| last_nh.get(d).cloned());
                        raw_log.push((t, Kind::Route, oi, r));
                    }
                    _ => {}
                }
            }
        }

        // hops sorted
        let mut hops: Vec<Hop> = hopmap
            .into_iter()
            .map(|((tx, rx, flow, seq), t)| Hop { t, tx, rx, flow, seq })
            .collect();
        hops.sort_by(|a, b| a.t.total_cmp(&b.t));
        forged.sort_by(|a: &Forged, b| a.t.total_cmp(&b.t));
        bl.sort_by(|a: &BlEv, b| a.t.total_cmp(&b.t));
        let mut bl_state: HashMap<(usize, usize), Vec<(f64, bool)>> = HashMap::new();
        for e in &bl {
            bl_state.entry((e.obs, e.target)).or_default().push((e.t, e.on));
        }

        let mut trust: Vec<TrustSeries> = trust_map
            .into_iter()
            .map(|((obs, nbr), mut pts)| {
                pts.sort_by(|a, b| a.0.total_cmp(&b.0));
                let ever_low = pts.iter().any(|p| p.1 < 0.6);
                TrustSeries { obs, nbr, pts, ever_low }
            })
            .collect();
        trust.sort_by_key(|s| (s.obs, s.nbr));

        // recv
        let flows: Vec<(u32, String)> = meta.flows.iter().map(|f| (f.id, f.src.clone())).collect();
        let mut recv: Vec<Vec<f64>> = vec![Vec::new(); flows.len()];
        #[derive(Deserialize)]
        struct Rx {
            event: String,
            t: f64,
            flow: u32,
        }
        for r in read_lines::<Rx>(&dir.join("gcs_recv.jsonl")) {
            if r.event == "rx" {
                if let Some(fi) = flows.iter().position(|f| f.0 == r.flow) {
                    recv[fi].push(r.t - tt);
                }
            }
        }
        for v in recv.iter_mut() {
            v.sort_by(|a, b| a.total_cmp(b));
        }

        // bounds
        let (mut x0, mut y0, mut x1, mut y1) = (0.0f64, 0.0f64, meta.area, meta.area);
        for (i, p) in pos0.iter().enumerate() {
            x0 = x0.min(p[0]);
            x1 = x1.max(p[0]);
            y0 = y0.min(p[1]);
            y1 = y1.max(p[1]);
            for (_, q) in &tracks[i] {
                x0 = x0.min(q[0]);
                x1 = x1.max(q[0]);
                y0 = y0.min(q[1]);
                y1 = y1.max(q[1]);
            }
        }
        let pad = 0.04 * meta.area;
        let bounds = [x0 - pad, x1 + pad, y0 - pad, y1 + pad];

        let mut run = Run {
            id: if meta.run_id.is_empty() {
                dir.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default()
            } else {
                meta.run_id.rsplit('/').next().unwrap_or("").to_string()
            },
            crypto: meta.crypto,
            attack: meta.attack,
            speed: meta.speed,
            mobile: mobile && meta.mobility != "none",
            seed: meta.seed,
            trust_on: meta.trust == "on",
            theta: meta.trust_theta,
            duration: meta.duration,
            range: meta.range_,
            rate: meta.rate,
            names,
            attacker,
            flows,
            bounds,
            pos0,
            tracks,
            hops: Vec::new(),
            drops: Vec::new(),
            forged,
            bl,
            bl_state,
            trust,
            log: Vec::new(),
            recv,
        };

        run.hops = hops;
        run.drops = run.compute_drops();
        run.build_log(raw_log);
        Ok(run)
    }

    /// A hop into the attacker is "dropped" when the attacker does not transmit the same
    /// (flow, seq) within 0.3 s afterwards.
    fn compute_drops(&self) -> Vec<(f64, u32)> {
        let Some(a) = self.attacker else { return Vec::new() };
        let mut out: HashMap<(u32, u64), Vec<f64>> = HashMap::new();
        for h in self.hops.iter().filter(|h| h.tx == a) {
            out.entry((h.flow, h.seq)).or_default().push(h.t);
        }
        self.hops
            .iter()
            .filter(|h| h.rx == a)
            .filter(|h| !out.get(&(h.flow, h.seq)).is_some_and(|v| v.iter().any(|u| *u >= h.t - 0.02 && *u <= h.t + 0.3)))
            .map(|h| (h.t, h.flow))
            .collect()
    }

    fn build_log(&mut self, raw: Vec<(f64, Kind, usize, Raw)>) {
        let ip_name = |s: &Option<String>| -> String { s.clone().unwrap_or_default() };
        let mut log = Vec::new();
        for (t, kind, obs, r) in raw {
            let on = self.names[obs].clone();
            let name_of_ip = |ip: &Option<String>, names: &Vec<String>| -> String {
                // ip "10.0.0.N" -> uavN, .254 -> gcs
                let s = ip_name(ip);
                match s.rsplit('.').next().and_then(|x| x.parse::<usize>().ok()) {
                    Some(254) => "gcs".into(),
                    Some(n) if names.iter().any(|m| *m == format!("uav{n}")) => format!("uav{n}"),
                    _ => s,
                }
            };
            let names = self.names.clone();
            let (text, key) = match kind {
                Kind::Forged => {
                    let to = name_of_ip(&r.to, &names);
                    let key = names.iter().position(|n| *n == to).map(|k| (obs, k));
                    (format!("{on} forged RREP → {to} (seq {})", r.seq.unwrap_or(0.0) as i64), key)
                }
                Kind::Blacklist | Kind::Unblacklist => {
                    let tg = name_of_ip(&r.node, &names);
                    let ti = names.iter().position(|n| *n == tg);
                    if kind == Kind::Blacklist {
                        let tv = ti.and_then(|ti| self.trust_at(obs, ti, t));
                        match tv {
                            Some(v) => (format!("{on} BLACKLISTS {tg} (trust {v:.2})"), None),
                            None => (format!("{on} BLACKLISTS {tg}"), None),
                        }
                    } else {
                        (format!("{on} unblacklists {tg}"), None)
                    }
                }
                Kind::Alarm => (
                    format!("{on} trust ALARM {} (T={:.2})", name_of_ip(&r.nbr, &names), r.tt.unwrap_or(0.0)),
                    None,
                ),
                Kind::LinkBreak => (format!("{on} link break {}", name_of_ip(&r.nbr, &names)), None),
                Kind::Route => {
                    let d = name_of_ip(&r.dst, &names);
                    let d = if d == "gcs" { String::new() } else { format!(" to {d}") };
                    let via = if r.nh.is_some() { format!(" via {}", name_of_ip(&r.nh, &names)) } else { String::new() };
                    (format!("{on} route{d}{via} ({} hops)", r.hops.unwrap_or(0)), None)
                }
            };
            log.push(LogEv { t, kind, text, key });
        }
        log.sort_by(|a, b| a.t.total_cmp(&b.t));
        self.log = log;
    }

    // ---------- queries ----------

    fn trust_at(&self, obs: usize, nbr: usize, t: f64) -> Option<f64> {
        let s = self.trust.iter().find(|s| s.obs == obs && s.nbr == nbr)?;
        let k = s.pts.partition_point(|p| p.0 <= t);
        if k == 0 {
            None
        } else {
            Some(s.pts[k - 1].1)
        }
    }

    pub fn pos(&self, i: usize, t: f64) -> [f64; 3] {
        let tr = &self.tracks[i];
        if tr.is_empty() {
            return self.pos0[i];
        }
        let k = tr.partition_point(|p| p.0 <= t);
        if k == 0 {
            return tr[0].1;
        }
        if k == tr.len() {
            return tr[k - 1].1;
        }
        let (a, b) = (&tr[k - 1], &tr[k]);
        let f = if b.0 > a.0 { (t - a.0) / (b.0 - a.0) } else { 0.0 };
        [0, 1, 2].map(|c| a.1[c] + (b.1[c] - a.1[c]) * f)
    }

    /// Items with time in [lo, hi].
    pub fn hops_in(&self, lo: f64, hi: f64) -> &[Hop] {
        let a = self.hops.partition_point(|h| h.t < lo);
        let b = self.hops.partition_point(|h| h.t <= hi);
        &self.hops[a..b.max(a)]
    }
    pub fn drops_in(&self, lo: f64, hi: f64) -> &[(f64, u32)] {
        let a = self.drops.partition_point(|h| h.0 < lo);
        let b = self.drops.partition_point(|h| h.0 <= hi);
        &self.drops[a..b.max(a)]
    }
    pub fn forged_in(&self, lo: f64, hi: f64) -> &[Forged] {
        let a = self.forged.partition_point(|h| h.t < lo);
        let b = self.forged.partition_point(|h| h.t <= hi);
        &self.forged[a..b.max(a)]
    }
    pub fn bl_in(&self, lo: f64, hi: f64) -> &[BlEv] {
        let a = self.bl.partition_point(|h| h.t < lo);
        let b = self.bl.partition_point(|h| h.t <= hi);
        &self.bl[a..b.max(a)]
    }

    fn is_bl(&self, obs: usize, target: usize, t: f64) -> bool {
        match self.bl_state.get(&(obs, target)) {
            Some(v) => {
                let k = v.partition_point(|p| p.0 <= t);
                k > 0 && v[k - 1].1
            }
            None => false,
        }
    }

    /// Per node: blacklisted by at least one observer at time t.
    pub fn blacklisted(&self, t: f64) -> Vec<bool> {
        let mut r = vec![false; self.names.len()];
        for &(o, tg) in self.bl_state.keys() {
            if self.is_bl(o, tg, t) {
                r[tg] = true;
            }
        }
        r
    }

    pub fn trust_rows(&self, t: f64, max: usize) -> Vec<TrustRow> {
        let mut rows: Vec<TrustRow> = Vec::new();
        for s in &self.trust {
            let ap = Some(s.nbr) == self.attacker;
            if !(ap || s.ever_low) {
                continue;
            }
            let k = s.pts.partition_point(|p| p.0 <= t);
            if k == 0 {
                continue;
            }
            let spark = (0..10)
                .map(|b| {
                    let end = t - 20.0 + (b as f64 + 1.0) * 2.0;
                    let j = s.pts.partition_point(|p| p.0 <= end);
                    if j == 0 {
                        None
                    } else {
                        Some(s.pts[j - 1].1)
                    }
                })
                .collect();
            rows.push(TrustRow {
                obs: s.obs,
                nbr: s.nbr,
                spark,
                cur: s.pts[k - 1].1,
                bl: self.is_bl(s.obs, s.nbr, t),
                attacker_pair: ap,
            });
        }
        rows.sort_by(|a, b| {
            b.attacker_pair
                .cmp(&a.attacker_pair)
                .then(a.cur.total_cmp(&b.cur))
                .then(a.obs.cmp(&b.obs))
        });
        rows.truncate(max);
        rows
    }

    /// Per node: has a path to gcs in the unit-disk graph (3D distance <= range) at time t.
    pub fn reach_gcs(&self, t: f64) -> Vec<bool> {
        let n = self.names.len();
        let mut seen = vec![false; n];
        let Some(g) = self.names.iter().position(|x| x == "gcs") else { return vec![true; n] };
        let pos: Vec<[f64; 3]> = (0..n).map(|i| self.pos(i, t)).collect();
        let mut q = vec![g];
        seen[g] = true;
        while let Some(u) = q.pop() {
            for w in 0..n {
                if !seen[w] {
                    let d2: f64 = (0..3).map(|c| (pos[u][c] - pos[w][c]).powi(2)).sum();
                    if d2.sqrt() <= self.range {
                        seen[w] = true;
                        q.push(w);
                    }
                }
            }
        }
        seen
    }

    /// True when gcs has no neighbour within range at time t.
    pub fn gcs_isolated(&self, t: f64) -> bool {
        let n = self.names.len();
        let Some(g) = self.names.iter().position(|x| x == "gcs") else { return false };
        let pg = self.pos(g, t);
        !(0..n).filter(|&i| i != g).any(|i| {
            let p = self.pos(i, t);
            (0..3).map(|c| (pg[c] - p[c]).powi(2)).sum::<f64>().sqrt() <= self.range
        })
    }

    /// Flow ids whose source has no path to gcs at time t.
    pub fn flows_no_path(&self, t: f64) -> Vec<u32> {
        let reach = self.reach_gcs(t);
        self.flows
            .iter()
            .filter(|(_, src)| self.names.iter().position(|x| x == src).is_some_and(|i| !reach[i]))
            .map(|f| f.0)
            .collect()
    }

    /// Per-flow stats followed by the overall stat (flow 0).
    pub fn delivery(&self, t: f64) -> Vec<FlowStat> {
        let win_len = 5.0;
        let mut out = Vec::new();
        let (mut sw, mut sc, mut ew, mut ec) = (0.0, 0.0, 0.0, 0.0);
        for (i, (f, src)) in self.flows.iter().enumerate() {
            let v = &self.recv[i];
            let upto = v.partition_point(|x| *x <= t) as f64;
            let before = v.partition_point(|x| *x <= t - win_len) as f64;
            let wl = win_len.min((t).max(0.0));
            let exp_w = self.rate * wl;
            let exp_c = self.rate * t.clamp(0.0, self.duration);
            let w = if exp_w > 0.5 { ((upto - before) / exp_w).min(1.0) } else { 0.0 };
            let c = if exp_c > 0.5 { (upto / exp_c).min(1.0) } else { 0.0 };
            sw += upto - before;
            sc += upto;
            ew += exp_w;
            ec += exp_c;
            out.push(FlowStat { flow: *f, src: src.clone(), win: w, cum: c });
        }
        out.push(FlowStat {
            flow: 0,
            src: "all".into(),
            win: if ew > 0.5 { (sw / ew).min(1.0) } else { 0.0 },
            cum: if ec > 0.5 { (sc / ec).min(1.0) } else { 0.0 },
        });
        out
    }

    /// Newest-first log lines at time t, forged RREPs to the same target collapsed.
    pub fn log_at(&self, t: f64, n: usize) -> Vec<LogLine> {
        let end = self.log.partition_point(|e| e.t <= t);
        let mut out: Vec<LogLine> = Vec::new();
        for e in self.log[..end].iter().rev() {
            if e.key.is_some() {
                if let Some((i, _)) = out.iter().enumerate().find(|(_, l)| l.kind == Kind::Forged && l.key == e.key) {
                    out[i].count += 1;
                    continue;
                }
            }
            out.push(LogLine { t: e.t, kind: e.kind, text: e.text.clone(), key: e.key, count: 1 });
            if out.len() >= n {
                break;
            }
        }
        out
    }
}
