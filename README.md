# 🧪 Playground

A collection of isolated proofs-of-concept, algorithm visualizers, benchmarks, and edge/cloud experiments.

## Index

| Category  | POC                                                          | Description                                                                                                                                     | Live Demo                                                                                   |
| :-------- | :----------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------ |
| **Algos** | [CIDR Binary Search Visualizer](./algos/cidr-binary-search/) | Compiles IPv4 CIDRs into a sorted `Uint32Array` binary buffer and animates `O(log N)` lookups with a 10k request benchmark (`p50`/`p95`/`p99`). | [Launch Demo ↗](https://vaibhav-sarwade-404.github.io/algos/playground/cidr-binary-search/) |

## Structure

- `algos/` — Data structures, search visualizers, and performance benchmarks
- `cloudflare/` — Workers, routing, and edge security experiments
- `node/` — Runtime patterns, secret caching, and backend utilities
- `security/` — Request fingerprinting, headers, and CSP tests

## Running Locally

Static HTML/JS POCs can be opened directly in a browser or served locally from the repo root:

```bash
npx serve .
```
