# gram-wallet-wasm

The wallet engine of Telegram's **Money** (Gram Wallet) built to
WebAssembly for [KomaruGram-Go](https://github.com/komarugif/komarugram-go),
which runs it in its wazero sandbox (`pkg/sandbox`).

The engine is [i582/wallet-engine](https://github.com/i582/wallet-engine),
Telegram's open (MIT OR Apache-2.0) Rust library behind the native TON
wallet of every official client: tdesktop embeds it through C++ bindings,
Telegram for Android through a JNI crate, Telegram Web K **as WebAssembly**
in the browser. This repository does for KomaruGram-Go what wasm-bindgen
does for Web K: it wraps the engine's public API in a small C-ABI shim
suited to a Go host.

The module lives in a repository of its own, and the client fetches it on
first use, pinned by URL and SHA-256 — the same way it fetches its H.264
and AAC decoders — because the money section is not offered to every
account, and a binary not needed by everyone does not belong in the
client's own binary.

## What is in the artifact (v0.0.1)

The first artifact carries the engine's TON address utilities, the surface
verified end to end under wazero on 2026-11-30:

| Export | C ABI | Meaning |
|---|---|---|
| `shim_alloc` | `(len: u32) -> *mut u8` | allocate `len` bytes in the module's linear memory for the host to write an input into |
| `shim_is_valid_address` | `(ptr: *const u8, len: u32) -> u8` | 1 when the string is a valid TON address, 0 when not |
| `shim_convert_to_raw` | `(ptr: *const u8, len: u32) -> *const u8` | the address converted to its raw `0:…` hex form as a NUL-terminated string, or NULL on invalid input |

`shim_alloc` does not free: inputs are short-lived and the module is
closed when its sandbox is. A real allocator comes with the host-import
ABI below.

## Building

```sh
rustup target add wasm32-wasip1
cargo build --release --target wasm32-wasip1
# target/wasm32-wasip1/release/gram_wallet_wasm.wasm
```

Versions the released artifact was built with (2026-11-30):

| What | Version |
|---|---|
| rustc | 1.100.1 (2026-11-25), pinned in `rust-toolchain.toml` |
| target | `wasm32-wasip1` |
| profile | release, `opt-level = "s"`, `panic = "abort"` |
| wallet-engine | commit `e59e0d8` (near v0.0.7), the pin of tdesktop 7.3.1, as a Cargo git dependency |

The engine itself asks for `rust-version` 1.96.1; anything from that up
builds. `rust-toolchain.toml` pins what was actually used.

**Windows note.** Rust needs a host linker for build scripts and proc
macros (serde_derive and friends), and the MSVC linker is not the only
`link` on a developer machine: the Git for Windows shell has
`/usr/bin/link` (coreutils), and cargo picks it if MSVC's `link.exe` is
not first in `PATH` — the failure looks like `link: extra operand`. Either
install Visual Studio Build Tools and build from a shell where
`link.exe` resolves to MSVC, or do what the 0.0.1 artifact did: a portable
[winlibs](https://github.com/brechtsaders/winlibs_mingw) MinGW
(x86_64-posix-seh UCRT 16.2.0) first in `PATH` and the
`stable-x86_64-pc-windows-gnu` host toolchain.

## Roadmap to the full client integration

The engine's host contract is six callbacks (protected secrets, journal,
statusless HTTP) and its API is async; a single-threaded wasm module
bridges both through the ABI that is still to design here:

1. host imports: HTTP carried to the client's MTProto
   `toncenter.performApiRequest` proxy, protected secrets to its
   TPM-sealed storage, journal to its SQLite;
2. an exported `poll` the client drives from a goroutine, replacing
   wasm-bindgen's promise glue;
3. the wallet lifecycle, transfers, gasless and TON Connect calls above
   that.

Until then the artifact is what the prototype proved: pure address work.

## License

MIT OR Apache-2.0, like the engine it builds.
