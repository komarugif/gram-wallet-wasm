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

## The bridge design

The engine's host contract is six callbacks (protected secrets, a durable
journal, statusless HTTP) and its API is async. The module turns that
inside out for a single-threaded wasm sandbox:

- every host callback is a **synchronous import** the Go host implements
  (module `host`, one import per call): the import answers within the
  call, so the engine's futures never wait on anything else;
- every engine operation is a **blocking export**: `block_on` runs the
  future to completion inside the call — no reactor, no poll loop, no
  wasm-bindgen glue;
- the **data plane** is one scratch buffer in the module's linear memory:
  the host writes everything it has to say (response bodies, secrets,
  journal records, diagnostics) as `[u32 length][bytes]` little-endian,
  and the module hands results back the same way. Strings the module
  passes the host are plain pointers and lengths.

JSON is the wire format for structured data: every engine type the ABI
touches is `Serialize`/`Deserialize` with camelCase names, so the host
parses and builds plain JSON.

## The ABI

Status codes are the ABI's contract and are stable within a major version.
`0` always means success with data in the scratch buffer; a positive code
names an error kind, with a diagnostic string in the scratch.

### Imports the host implements (module `host`)

| Import | Signature | Codes |
|---|---|---|
| `host_statusless_http` | `(post: i32, url_ptr, url_len, body_ptr, body_len, timeout_ms: i32) -> i32` | 0 = body in scratch; 1 Offline, 2 Timeout, 3 ConnectionLost, 4 PolicyViolation, 5 ResponseTooLarge, 6 Cancelled, 7 Other |
| `host_secret_read` | `(reason: i32, prompt_ptr, prompt_len, ref_ptr, ref_len) -> i32` | 0 = secret in scratch; 1 NotFound, 2 AuthenticationFailed, 3 Cancelled, 4 Unavailable, 5 PolicyViolation, 6 Other |
| `host_secret_store` | `(ref_ptr, ref_len, data_ptr, data_len, require_user_presence: i32) -> i32` | 0 ok; 1..6 as above |
| `host_secret_delete` | `(ref_ptr, ref_len) -> i32` | 0 ok; 1..6 as above |
| `host_journal_load` | `(record_id_ptr, record_id_len, slot_ptr, slot_len) -> i32` | 0 = record JSON in scratch; 1 = absent; 2 Unavailable, 3 CorruptData, 4 Cancelled, 5 Other |
| `host_journal_compare_exchange` | `(mutation_ptr, mutation_len) -> i32` | 0 = result JSON in scratch; 2..5 as above |

The journal records and the compare-exchange mutation are the engine's
own JSON: `{"version": u64, "payload": [u8]}` and
`{"key": {"recordId", "slot"}, "expectedVersion": u64|null,
"replacement": {"version", "payload"}}`; the result is
`{"applied": bool, "current": {...}|null}`.

The secret-read reason codes: 0 CreateWallet, 1 SignTransfer,
2 SignTonConnectProof, 3 PrepareKeyRotation, 4 EncryptComment,
5 DecryptComment, 6 RevealRecoveryPhrase, 7 DeriveTonConnectSessionKey,
8 SignTonConnectData. The prompt string is user-facing authentication
text supplied by the engine.

### Exports the host calls

| Export | Signature | Result |
|---|---|---|
| `shim_init` | `() -> i32` | module state; 0 ok |
| `shim_scratch_ptr` / `shim_scratch_len` | `() -> *mut u8` / `() -> u32` | the scratch buffer (4 MiB) |
| `shim_lifecycle_new` | `() -> i32` | lifecycle over the host's storage |
| `shim_create_wallet` | `(record_id_ptr, record_id_len) -> i32` | CreatedWallet JSON: descriptor + one-shot 12-word phrase (testnet in this version) |
| `shim_import_wallet` | `(request_ptr, request_len) -> i32` | ImportWalletRequest JSON in, descriptor JSON out |
| `shim_reveal_recovery_phrase` | `(descriptor_ptr, descriptor_len) -> i32` | `{"phrase": "..."}` after the host's authentication |
| `shim_delete_wallet` | `(descriptor_ptr, descriptor_len) -> i32` | deletes the protected secret |
| `shim_client_open` | `(config_ptr, config_len) -> i32` | WalletClientConfig JSON in |
| `shim_client_refresh` | `() -> i32` | WalletUpdate JSON |
| `shim_client_load_more_activity` | `() -> i32` | WalletUpdate JSON |
| `shim_client_snapshot` | `() -> i32` | WalletSnapshot JSON |
| `shim_client_send` | `(request_ptr, request_len) -> i32` | SendRequest JSON in, SendResult JSON out. Signs, journals and submits. |
| `shim_client_preview_send` | `(request_ptr, request_len) -> i32` | SendPreviewRequest JSON in. Returns `"ready"`, `"insufficientFunds"` or `"insufficientFees"` in the scratch buffer. The host reads the estimated debit from the emulation response. |
| `shim_client_prepare_transfer` | `(request_ptr, request_len) -> i32` | PrepareTransferRequest JSON in, PreparedTransfer JSON out. Signs both delivery forms for one sequence number and validity window. |
| `shim_client_send_boc` | `(request_ptr, request_len) -> i32` | SendBocRequest JSON in, SendResult JSON out. Journals the prepared external BOC before calling the submission host. |
| `shim_client_resolve_pending` | `() -> i32` | SendSnapshot JSON with the current submission phase and any chain evidence. |
| `shim_client_shutdown` | `() -> i32` | idempotent |
| `shim_ton_connect_account` | `(descriptor_ptr, descriptor_len) -> i32` | TonConnectAccountInfo JSON: address, network, walletStateInit, publicKey. Reads no secret. |
| `shim_ton_connect_sign_proof` | `(request_ptr, request_len) -> i32` | TonConnectProofSignRequest JSON in (descriptor, domain, timestamp, payload), TonConnectProofSignature JSON out. After the host's authentication. |
| `shim_ton_connect_derive_session` | `(request_ptr, request_len) -> i32` | `{descriptor, dappClientId, nonce}` in, `{clientId, signingPublicKey}` out. The derived session is held in the module state until dropped. |
| `shim_ton_connect_challenge` | `(request_ptr, request_len) -> i32` | `{challenge: [u8]}` in (the server's 104 bytes), `{answer: [u8]}` out |
| `shim_ton_connect_seal` | `(request_ptr, request_len) -> i32` | `{eventId, account, proof?, devicePlatform, deviceAppName, deviceAppVersion}` in, `{body: [u8]}` out: the connect event, sealed |
| `shim_ton_connect_seal_error` | `(request_ptr, request_len) -> i32` | `{eventId, code, message}` in, `{body: [u8]}` out: the refusal, sealed |
| `shim_ton_connect_drop_session` | `() -> i32` | drops the held session; the key material is gone |
| `shim_ton_connect_decrypt_request` | `(request_ptr, request_len) -> i32` | `{body: [u8], now: u64}` in: one request the server relayed, sealed to the session key. Out: `{kind, id, method, requestId?, send?, signData?, errorCode?, errorMessage?}` — `sendTransaction` carries the engine's own SendRequest JSON, `signData` its payload, `disconnect` nothing, `unsupported` the RPC error to answer with. |
| `shim_ton_connect_sign_data` | `(request_ptr, request_len) -> i32` | `{descriptor, request, domain, timestamp}` in, the engine's signed data out, after the host's authentication |
| `shim_ton_connect_seal_response` | `(request_ptr, request_len) -> i32` | `{requestId, signedBoc? \| signedData?}` in, `{body: [u8]}` out: the accepted `sendTransaction` or `signData` response, sealed |
| `shim_ton_connect_seal_disconnect` | `(request_ptr, request_len) -> i32` | `{requestId}` in, `{body: [u8]}` out: the accepted dApp-initiated disconnect, sealed |
| `shim_ton_connect_seal_request_error` | `(request_ptr, request_len) -> i32` | `{requestId, code, message}` in — `code` one of `unknown`, `badRequest`, `unknownApp`, `userDeclined`, `methodNotSupported` — `{body: [u8]}` out: the refusal, sealed |
| `shim_ton_connect_export_session` | `() -> i32` | `{persisted}` out: the held session's key pair as the engine's `PersistedSessionKeyPair` JSON, for the host's protected storage |
| `shim_ton_connect_restore_session` | `(request_ptr, request_len) -> i32` | `{persisted, dappClientId, signingPublicKey, address, network}` in: the stored session restored into the module state. Reads no protected secret. |
| `shim_ton_connect_seal_disconnect_event` | `(request_ptr, request_len) -> i32` | `{eventId}` in, `{body: [u8]}` out: the wallet-initiated disconnect event, sealed |
| `shim_alloc` | `(len: i32) -> *mut u8` | input buffer (never freed; see v0.0.1) |
| `shim_is_valid_address` | `(ptr, len) -> i32` | 1 or 0 |
| `shim_convert_to_raw` | `(ptr, len) -> *const u8` | NUL-terminated raw form, or NULL |

Every structured result comes back through the scratch buffer as
`[u32 length][bytes]` with the export's return telling success (0) or
failure (1, a diagnostic string in the scratch; 2, the module is not
initialized). `shim_create_wallet` creates testnet wallets.

For a sponsored Telegram transfer, prepare both delivery forms, then pass the
external BOC, sequence number and expiry to `shim_client_send_boc`. The host
submits both BOCs in the same `wallet.sendTransfer` request so Telegram can
choose the delivery form.

## The engine patch

The tree under `engine/` is upstream's, at the commit `Cargo.toml` pins,
with `patches/0001-restore-derived-session.patch` applied — the way
tdesktop carries its own `wallet-engine.patch` over its pin. The patch
adds two methods to `TonConnectDerivedSession`, nothing else:

- `persisted_keypair_json()` — the session's key pair as the engine's own
  `PersistedSessionKeyPair` JSON, for a host that offers to keep the
  session key in its protected storage;
- `restore(persisted, dappClientId, signingPublicKey, address, network)` —
  the session back from that pair and the public fields the connect
  answered.

Upstream keeps no session material anywhere by design: every device
re-derives the session from the wallet's secret when a request needs it.
KomaruGram-Go has no vault to keep a derived secret warm in, so its host
offers the user the choice (GRAM_WALLET.md §2.5), and a kept key lets the
requests of a connected dApp be served without asking for the wallet's
secret again. Everything the session validates — the request's network,
address and client id, the signature's signing key — is checked by the
engine on every use, restored or derived.

To move to a new engine commit: vendor its tree into `engine/` (without
`.git`, without the directories its `Cargo.toml` already excludes from
the workspace — `bindgen`, `examples`, `web`, `verification`, `xtask`,
`packaging` — and without its `.gitattributes`, which tracks the example
snapshots in git-lfs), re-apply `patches/` (or drop the ones upstream
took), and update the `rev` in `Cargo.toml` in the same change.

## What was verified (2026-11-30, under wazero in KomaruGram-Go's sandbox)

The full host contract, end to end (the TON Connect exports of the
2026-12-04 build are verified by the client's tests the same way): creation (mnemonic through the
protected-secret store import, `require_user_presence` = 1), the reveal
(read import, reason 6, phrase returned), a client open and refresh — two
provider requests through the HTTP import answered from Toncenter v2
fixtures — the snapshot with the account ready and the fixture's
balance, then shutdown and delete. The Go side of that verification is
kept for the client's integration tests.

## Building

```sh
rustup target add wasm32-wasip1
cargo build --locked --release --target wasm32-wasip1
zstd --ultra -22 -f target/wasm32-wasip1/release/gram_wallet_wasm.wasm \
  -o dist/gram_wallet_wasm.wasm.zst
```

The released `dist/gram_wallet_wasm.wasm.zst` files were compressed with
the `zstd --ultra -22` the command names where the zstd CLI was at hand,
and with Go's `klauspost/compress` at encoder level 22 where it was not —
the same library the client decompresses with, and the same frame format
either way.

Build and checksums for `dist/gram_wallet_wasm.wasm.zst`.

| What | Version |
|---|---|
| rustc | 1.100.1 (2026-11-25), pinned in `rust-toolchain.toml` |
| target | `wasm32-wasip1` |
| profile | release, `opt-level = "s"`, `panic = "abort"` |
| wallet-engine | commit `e59e0d8` (near v0.0.7), the pin of tdesktop 7.3.1: the git dependency, patched to the tree vendored under `engine/` with `patches/0001-restore-derived-session.patch` applied |
| SHA-256 (wasm) | `824173d4b7e4b791766279a437938be29dc3efa59257fc41c45ae1ef801c831b` |
| SHA-256 (wasm.zst) | `5fb5b56e10c55edaf59bd890887c18713b4e57fa74cde082c877f8ddd04ef02d` |

The engine itself asks for `rust-version` 1.96.1; anything from that up
builds. `rust-toolchain.toml` pins what was actually used.

**Windows note.** Rust needs a host linker for build scripts and proc
macros (serde_derive and friends), and the MSVC linker is not the only
`link` on a developer machine: the Git for Windows shell has
`/usr/bin/link` (coreutils), and cargo picks it if MSVC's `link.exe` is
not first in `PATH` — the failure looks like `link: extra operand`. Either
install Visual Studio Build Tools and build from a shell where
`link.exe` resolves to MSVC, or do what the released artifacts did: a
portable [winlibs](https://github.com/brechtsanders/winlibs_mingw) MinGW
(x86_64-posix-seh UCRT 16.2.0) first in `PATH` and the
`stable-x86_64-pc-windows-gnu` host toolchain. Note also that a
`rust-toolchain.toml` with `channel = "1.100.1"` resolves to the default
host's flavour (MSVC on Windows); on a machine without MSVC export
`RUSTUP_TOOLCHAIN=stable-x86_64-pc-windows-gnu` to override it.

## License

MIT OR Apache-2.0, like the engine it builds.
