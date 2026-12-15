# Architecture and Porting Conventions

`sofia-sip-rs` is a layered Rust port of `freeswitch/sofia-sip` at upstream commit `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`. The workspace intentionally mirrors the upstream library layering so each porting wave can implement one subsystem without cross-cutting rewrites.

## Dependency DAG

| Crate | Internal dependencies |
| --- | --- |
| `sofia-su` | None |
| `sofia-features` | None |
| `sofia-ipt` | None |
| `sofia-sdp` | None |
| `sofia-bnf` | None |
| `sofia-url` | `sofia-bnf`, `sofia-su` |
| `sofia-soa` | `sofia-bnf`, `sofia-sdp`, `sofia-su` |
| `sofia-sresolv` | `sofia-su`, `sofia-url` |
| `sofia-msg` | `sofia-bnf`, `sofia-su`, `sofia-url` |
| `sofia-stun` | `sofia-sresolv`, `sofia-su` |
| `sofia-sip` | `sofia-bnf`, `sofia-msg`, `sofia-su`, `sofia-url` |
| `sofia-http` | `sofia-bnf`, `sofia-msg`, `sofia-su`, `sofia-url` |
| `sofia-tport` | `sofia-http`, `sofia-msg`, `sofia-stun`, `sofia-su`, `sofia-url` |
| `sofia-nta` | `sofia-bnf`, `sofia-msg`, `sofia-sip`, `sofia-sresolv`, `sofia-su`, `sofia-tport`, `sofia-url` |
| `sofia-nth` | `sofia-http`, `sofia-msg`, `sofia-su`, `sofia-tport`, `sofia-url` |
| `sofia-nea` | `sofia-msg`, `sofia-nta`, `sofia-sip`, `sofia-su`, `sofia-url` |
| `sofia-iptsec` | `sofia-bnf`, `sofia-http`, `sofia-ipt`, `sofia-msg`, `sofia-nta`, `sofia-sip`, `sofia-su`, `sofia-url` |
| `sofia-nua` | `sofia-bnf`, `sofia-iptsec`, `sofia-msg`, `sofia-nea`, `sofia-nta`, `sofia-sdp`, `sofia-sip`, `sofia-soa`, `sofia-sresolv`, `sofia-stun`, `sofia-su`, `sofia-tport`, `sofia-url` |
| `sofia-sip-ua` | `sofia-bnf`, `sofia-features`, `sofia-http`, `sofia-ipt`, `sofia-iptsec`, `sofia-msg`, `sofia-nea`, `sofia-nta`, `sofia-nth`, `sofia-nua`, `sofia-sdp`, `sofia-sip`, `sofia-soa`, `sofia-sresolv`, `sofia-stun`, `sofia-su`, `sofia-tport`, `sofia-url` |
| `sofia-utils` | `sofia-sip-ua` |

The dependency direction is strict: lower-level utility and parsing crates must not depend on higher-level transaction, transport, security, or user-agent crates.

## Rust conventions

- Write safe, idiomatic Rust. `#![forbid(unsafe_code)]` is the default posture; any future exception must be narrowly scoped, justified, and reviewed.
- Use `thiserror` for fallible library APIs. Error types should preserve enough context for callers without exposing private implementation details.
- Use `bytes::Bytes` and `bytes::BytesMut` for protocol buffers instead of ad-hoc `Vec<u8>` ownership.
- Use `tokio` for asynchronous I/O, timers, and synchronization. Do not recreate the upstream C event-loop API shape unless it is required as an internal compatibility layer.
- Use `tracing` for instrumentation and diagnostics rather than direct logging macros or global log state.
- Prefer strongly typed parsers and protocol values over stringly typed APIs, while preserving exact wire behavior.
- Keep shared crate versions in the root `[workspace.dependencies]`; member crates should use `workspace = true` rather than independent version requirements.

## Porting tests and vectors

- Port upstream `torture_*.c` and `test_*.c` cases into Rust unit or integration tests alongside the crate being ported.
- Preserve protocol test vectors byte-for-byte where they encode wire formats, canonical parsing behavior, checksums, or authentication digests.
- Keep upstream fixture files in the owning crate's `tests/` or `tests/fixtures/` directory when they are needed.
- Tests should validate behavior, not mirror C implementation structure. Where upstream behavior is ambiguous, document the observed behavior and cite the upstream source file in the test.

## Parallel-wave editing rules

- Each agent should edit only the crate directories assigned to its wave, normally `crates/<crate-name>/**`.
- Do not edit the root `Cargo.toml`, another crate, or shared documentation in a feature wave unless the user explicitly assigns that work; these files are bootstrap coordination points.
- Public APIs needed by downstream crates should be small, documented, and additive. Avoid changing another wave's API surface in the same PR.
- Run `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace` before opening or updating a PR.
