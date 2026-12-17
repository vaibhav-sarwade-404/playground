# ⚡ CIDR Binary Compiler & Search Visualizer

An interactive, zero-dependency visualizer and benchmark simulating zero-copy IPv4 CIDR lookups in a **Cloudflare Worker**.

🔗 **[Open Live Visualizer](https://vaibhav-sarwade-404.github.io/playground/algos/cidr-binary-search/)**

## What It Proves

- **Build-Time Binary Packing:** Parses IPv4 CIDRs/IPs, normalizes network masks, merges overlapping/contiguous intervals, and packs them into a flat `Uint32Array` (`[start0, end0, start1, end1, ...]`)—requiring only **8 bytes per range** (~400 KB for 50,000 ranges) and zero V8 heap allocations.
- **Sub-Microsecond `O(log N)` Lookup:** Performs binary search directly over the raw `ArrayBuffer`, finding any IP across 50,000 ranges in at most **16 comparisons** (`< 2 µs` p99).
- **Worst-Case Targeting & 10k Benchmark:** Auto-generates configurable CIDR datasets (10k–250k), identifies leaf nodes at maximum binary-search tree depth, animates `LOW`/`MID`/`HIGH` pointer movement, and benchmarks 10,000 requests with `p50`, `p95`, and `p99` latency metrics.

## Files

- `index.html` — UI layout, metrics dashboard, and `.bin` file loader/exporter
- `style.css` — Dark-mode styling and array slot animations
- `app.js` — CIDR bitwise compiler, interval merger, binary search stepper, and 10k benchmark runner
