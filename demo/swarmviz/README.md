# swarmviz

Terminal replay (ratatui) of one finished UAV-swarm sinkhole emulation run:
map with packet hops, forged RREPs, drops and blacklisting, trust sparklines,
delivery gauges and an event log. Read-only on the run directory.

## Build and run

    source ~/.cargo/env
    nice cargo build --release
    target/release/swarmviz ../../results/matrix/m_none_black_s0_r1_ton
    target/release/swarmviz RUN_A --compare RUN_B      # side by side, same clock
    target/release/swarmviz RUN --dump-at 8 --width 120 --height 34   # one frame as text

Options: `--speed X`, `--start T` (sim seconds relative to traffic start), `--ascii` (use `!`/`x` instead of the skull/cross glyphs).
Terminal of at least 120x34 recommended. Sim time 0 = traffic start; the replay begins at -6 s (route warm-up).

## Keys

space pause | left/right seek -/+5 s | +/- speed (0.25 .. 16) | r restart | q or Esc quit

## Suggested demo runs (results/matrix)

- `m_none_black_s0_r1_toff` vs `m_none_black_s0_r1_ton` with `--compare` (static black hole, trust off vs on); `demo/run_demo.sh` does this.
- `m_none_black_s0_r1_ton` alone: forged RREPs at t<0, blacklisting at ~+5 s, PDR recovering.
- `m_none_off_s5_r1_ton`: mobile swarm, no attack (link breaks and re-routing).
