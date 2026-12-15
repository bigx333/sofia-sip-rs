# sofia-sip-rs

A Rust port of [`freeswitch/sofia-sip`](https://github.com/freeswitch/sofia-sip), the Sofia SIP user-agent library. The port is organized as a Cargo workspace so independent protocol layers can be ported and reviewed incrementally.

## Upstream baseline

- Upstream repository: <https://github.com/freeswitch/sofia-sip>
- Baseline commit: `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`
- License: LGPL-2.1-or-later (see [`LICENSE`](LICENSE))

This repository is currently at **Wave 0: workspace bootstrap**. The crates compile, but their implementations are placeholders until later porting waves.

## Workspace crates

| Crate | Responsibility |
| --- | --- |
| `sofia-su` | Core utility primitives: time, memory, logging, and event-loop support. |
| `sofia-features` | Feature and capability metadata. |
| `sofia-ipt` | Encoding, charset, token, and unique-identifier helpers. |
| `sofia-sdp` | SDP parsing and generation. |
| `sofia-bnf` | Low-level grammar and parser primitives. |
| `sofia-url` | URI and SIP URL parsing, formatting, and mapping. |
| `sofia-soa` | SDP offer/answer session logic. |
| `sofia-sresolv` | Asynchronous DNS and SIP resolution. |
| `sofia-msg` | Generic message parsing framework. |
| `sofia-stun` | STUN protocol and client support. |
| `sofia-sip` | SIP messages, headers, tags, and parsing. |
| `sofia-http` | HTTP messages, headers, tags, and parsing. |
| `sofia-tport` | Transport layer for UDP, TCP, TLS, and WebSocket signaling. |
| `sofia-nta` | SIP transaction engine. |
| `sofia-nth` | HTTP transaction handling. |
| `sofia-nea` | SIP event notification agent. |
| `sofia-iptsec` | Authentication and SIP security helpers. |
| `sofia-nua` | High-level SIP user-agent API. |
| `sofia-sip-ua` | Umbrella crate re-exporting the Sofia SIP UA stack. |
| `sofia-utils` | Command-line utilities ported from the upstream utils directory. |

## Development

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the porting conventions and parallel-workflow rules.
