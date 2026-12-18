# Live demo script (about 90 s inside a 10-minute talk)

All times are sim seconds relative to traffic start (t = 0); the replay starts at -6 s.
Numbers below come from `swarmviz --dump-at` and the run logs in `results/matrix/`:
static `m_none_black_s0_r3_{toff,ton}` (black hole = uav12, seed 3),
mobile `m_none_black_s5_r4_{toff,ton}` (5 m/s, seed 4),
crypto `m_ecdsa_off_s10_r4_ton` vs `m_mldsa87_off_s10_r4_ton` (no attacker, 10 m/s, seed 4, trust on).

Say this honestly in the talk: "this is seed 3, one of the better seeds; across five seeds the static black-hole PDR goes from 0.18 to 0.59".

Before the talk: terminal at least 140x40 (compare view needs height >= 28 for the bottom panels),
`demo/swarmviz/target/release/swarmviz` built. Test all three commands once.

## Part 1: static compare (about 40 s) - `demo/run_demo.sh 0 --start -6`

Left = A, trust OFF; right = B, trust ON. Header shows COMPARE, PDR bars per side.
Whole run: PDR off 0.03, on 0.81; attacker share of delivered traffic 0.97 -> 0.09; false positive rate 0.

| Time | Key / action | Say | What is on screen |
|---|---|---|---|
| -6 .. -4 s | start, speed x1 | "Warm-up. The attacker, UAV 12, answers route requests with forged RREPs." | first forged RREPs at t = -4.0 s (uav12 -> uav11, uav8, uav1), red lines on map |
| 0 s | nothing | "Traffic starts; the flows get sucked into UAV 12." | both sides PDR 0% at t = 0 |
| about +5 s | press `space` at the first BLACKLIST | "Trust drops below theta = 0.4 and a neighbour blacklists the attacker." | uav8 BLACKLISTS uav12 at t = +5.2 s (trust 0.33); Trust panel shows falling sparklines tagged BL |
| +10 s | `space` to resume, point at bars | "Left: trust off, stuck near zero. Right: trust on, recovering." | 5 s window / cumulative: off 3% / 2%, on 82% / 42% |
| +30 s | point at bars | "The gap keeps growing." | off 3% / 3%, on 92% / 74% |
| +89 s | point at bars | "End of run." | off 3% / 3%, on 88% / 81% (matches the whole-run 0.03 vs 0.81) |

Also true and worth one sentence: the attacker is blacklisted, unblacklisted and re-blacklisted over the run
(uav8, uav11 and uav1 unblacklist uav12 at about +35 s, uav1 re-blacklists at +39.1 s, uav8 and uav11 at about +50 s).

## Part 2: mobile run (about 25 s) - `demo/run_demo.sh 5 --start -6`

Same attack, UAVs fly at 5 m/s. Whole run: PDR off 0.28, on 0.48. The gain is partial: trust helps less under mobility.

| Time | Key / action | Say | What is on screen |
|---|---|---|---|
| -4 s | start, `+` for x2 speed | "Same attack, now at 5 m/s." | forged RREPs start at t = -4.0 s |
| +10 s | point at bars | "Trust ON recovers faster at first." | 5 s window / cumulative: off 17% / 9%, on 57% / 29% |
| +30 s | point at bars | "But the gap is smaller than in the static case." | off 25% / 28%, on 33% / 43% |
| +60 s | point at bars | "Moving nodes keep changing routes, so trust has less time to settle." | off 11% / 35%, on 35% / 54% |
| +89 s | point at bars | "Trust helps, but only partly under mobility." | off 0% / 28%, on 19% / 48% (matches 0.28 vs 0.48) |

## Part 3: crypto compare (about 25 s) - `demo/run_demo.sh crypto --start -6`

Left = ECDSA, right = ML-DSA-87. No attacker, 10 m/s, trust on in both. Point at both PDR bars.

| Time | Key / action | Say | What is on screen |
|---|---|---|---|
| +5 s | point at both bars | "Same network, only the signature scheme differs." | 5 s window / cumulative: ECDSA 53% / 53%, ML-DSA-87 15% / 15% |
| +20 s | point at bars | "ML-DSA-87 collapses." | ECDSA 78% / 66%, ML-DSA-87 2% / 11% |
| +60 s | point at bars | "It does not recover." | ECDSA 59% / 50%, ML-DSA-87 0% / 4% |
| +89 s | point at bars | "The cause is signature size, not CPU time. ML-DSA-87 messages need several IP fragments, failed discoveries trigger more RREQ floods, and the channel congests." | ECDSA 29% / 40%, ML-DSA-87 0% / 4% (whole run 0.04) |

Caveat to say: this is the worst case, one seed. ML-DSA-65 normally costs only 0.06-0.15 PDR under mobility.

## Key cheat sheet

`space` pause | left/right seek -/+5 s | `+`/`-` speed | `r` restart (returns to --start) | `q` quit.
Use `--start T` to begin elsewhere, `--speed X` for a faster default.

## Fallback

- Terminal too small: message "terminal too small ... need >= 50x14" appears; enlarge the window,
  reduce font size (Ctrl+minus), or use the single-run view (call `swarmviz RUN` directly).
  The compare view hides its bottom panels below height 28.
- Glyphs (skull / cross) broken or missing in the font: add `--ascii`
  (`demo/run_demo.sh 0 --start -6 --ascii`).
- Colours washed out: use a dark terminal theme; yellow tags need a dark background.
- Anything fails (binary missing, run dir missing, slow machine): show pre-taken screenshots, made beforehand with
  `swarmviz RUN --compare RUN2 --dump-at T --width 140 --height 40 > shot.txt` for T = 5, 30, 89 (static, 5 m/s, crypto)
  plus a terminal screenshot of the compare view. Keep them in the backup slides.
