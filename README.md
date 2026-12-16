# sofia-sip-rs

A safe, asynchronous Rust port of [`freeswitch/sofia-sip`](https://github.com/freeswitch/sofia-sip), the Sofia SIP user-agent library. The completed workspace contains 20 crates: the 18 `libsofia-sip-ua` library layers, the `sofia-sip-ua` umbrella crate, and the `sofia-utils` command-line tools.

The port uses Tokio for asynchronous networking and timers, typed Rust values for protocol messages, and `#![forbid(unsafe_code)]` across the implementation while preserving Sofia-SIP's wire behavior and upstream test vectors.

## Upstream baseline

- Upstream repository: <https://github.com/freeswitch/sofia-sip>
- Baseline commit: `22a2c2a3cb7221324ac9faa91bbd885bdb86495c`
- License: LGPL-2.1-or-later (see [`LICENSE`](LICENSE))

## Crate map

| Rust crate | Upstream C source | Responsibility |
| --- | --- | --- |
| `sofia-su` | `libsofia-sip-ua/su` | Core utility primitives: time, memory, logging, networking, and event support. |
| `sofia-features` | `libsofia-sip-ua/features` | Feature and capability metadata. |
| `sofia-ipt` | `libsofia-sip-ua/ipt` | Encoding, charset, token, and unique-identifier helpers. |
| `sofia-sdp` | `libsofia-sip-ua/sdp` | RFC 4566 SDP parsing, generation, comparison, and matching. |
| `sofia-bnf` | `libsofia-sip-ua/bnf` | Low-level grammar and parser primitives. |
| `sofia-url` | `libsofia-sip-ua/url` | URI and SIP URL parsing, formatting, comparison, and mapping. |
| `sofia-soa` | `libsofia-sip-ua/soa` | RFC 3264 SDP offer/answer session logic. |
| `sofia-sresolv` | `libsofia-sip-ua/sresolv` | Asynchronous DNS and RFC 3263 SIP resolution. |
| `sofia-msg` | `libsofia-sip-ua/msg` | Generic message parsing, MIME, authentication, and date primitives. |
| `sofia-stun` | `libsofia-sip-ua/stun` | STUN wire protocol, client, discovery, and mini server. |
| `sofia-sip` | `libsofia-sip-ua/sip` | SIP messages, headers, methods, tags, status, and parsing. |
| `sofia-http` | `libsofia-sip-ua/http` | HTTP messages, headers, methods, status lines, and parsing. |
| `sofia-tport` | `libsofia-sip-ua/tport` | UDP, TCP, TLS, and WebSocket signaling transports. |
| `sofia-nta` | `libsofia-sip-ua/nta` | RFC 3261/3262/3263 SIP transaction engine. |
| `sofia-nth` | `libsofia-sip-ua/nth` | HTTP/1.x client and server transaction engines. |
| `sofia-nea` | `libsofia-sip-ua/nea` | RFC 3265/6665 event subscription and notification architecture. |
| `sofia-iptsec` | `libsofia-sip-ua/iptsec` | Digest/Basic authentication and SIP security helpers. |
| `sofia-nua` | `libsofia-sip-ua/nua` | High-level asynchronous SIP user-agent API. |
| `sofia-sip-ua` | `libsofia-sip-ua` as a whole | Umbrella crate re-exporting all 18 library layers plus a curated prelude. |
| `sofia-utils` | `utils/` and `libsofia-sip-ua/stun/stunc.c` | Command-line utilities: `sip-date`, `sip-dig`, `sip-options`, and `stunc`. |

## Quick start

Use the umbrella crate when embedding the complete stack:

```toml
[dependencies]
sofia-sip-ua = { git = "https://github.com/bigx333/sofia-sip-rs", package = "sofia-sip-ua" }
tokio = { version = "1", features = ["full"] }
```

```rust,no_run
use sofia_sip_ua::prelude::*;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut config = NuaConfig::default();
    config.from_uri = "sip:alice@example.com".to_owned();

    let (ua, mut events) = Nua::start(config).await?;
    let peer = ua.handle("sip:bob@192.0.2.10:5060;transport=udp");
    peer.options(RequestOptions::default()).await?;

    while let Some(event) = events.recv().await {
        if matches!(event, NuaEvent::ROptions(_)) {
            println!("OPTIONS status: {:?}", event.status());
            break;
        }
    }

    ua.shutdown().await?;
    Ok(())
}
```

The [`prelude`](crates/sofia-sip-ua/src/lib.rs) exports the high-level user agent, transaction engines, authentication types, event subscription types, transport types, SIP/HTTP/SDP message types, DNS resolution, and STUN discovery types. Layer-specific items remain available under modules such as `sofia_sip_ua::nta`, `sofia_sip_ua::sdp`, and `sofia_sip_ua::iptsec`.

`crates/sofia-sip-ua/tests/e2e_stack.rs` contains full loopback examples covering:

1. Authenticated REGISTER, INVITE with SDP offer/answer, INFO, re-INVITE, and BYE.
2. Presence SUBSCRIBE, NOTIFY, payload update, and unsubscribe.
3. HTTP/1.1 Digest authentication between the NTH client and server.
4. STUN binding discovery and RFC 3263 SIP DNS resolution.

Run those examples as tests with:

```sh
cargo test -p sofia-sip-ua --test e2e_stack
```

## Command-line tools

Build all utility binaries:

```sh
cargo build -p sofia-utils --bins
```

| Tool | Purpose | Example |
| --- | --- | --- |
| `sip-date` | Parse and print SIP/HTTP dates in numeric or SIP formats. | `cargo run -p sofia-utils --bin sip-date -- --help` |
| `sip-dig` | Resolve SIP URIs using RFC 3263 NAPTR/SRV/address procedures. | `cargo run -p sofia-utils --bin sip-dig -- sip:example.com` |
| `sip-options` | Send a SIP OPTIONS (or configured method) request and print the response. | `cargo run -p sofia-utils --bin sip-options -- sip:example.com` |
| `stunc` | Perform STUN binding, NAT-type, and lifetime probes; can also run the mini server. | `cargo run -p sofia-utils --bin stunc -- stun.example.org` |

## Build, lint, and test

The workspace MSRV is Rust 1.88, matching the minimum versions required by the locked dependency graph. CI uses the current stable Rust toolchain.

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

`Cargo.lock` is committed and kept current so `--locked` builds are reproducible.

See [`ARCHITECTURE.md`](ARCHITECTURE.md) for the dependency DAG, porting conventions, and test-vector policy.
