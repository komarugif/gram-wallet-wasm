// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The C-ABI shim in this repository is new code; the wallet-engine it
// builds is upstream's (i582/wallet-engine), under its own MIT OR
// Apache-2.0 licenses.

//! A C-ABI bridge between the wallet engine and a Go host (wazero).
//!
//! The engine's host contract is six callbacks — protected secrets, a
//! durable journal, and statusless HTTP — and its API is async. This
//! module turns that contract inside out for a single-threaded wasm
//! sandbox: the callbacks become synchronous imports the Go host
//! implements (one import per host call), and the async API becomes
//! blocking exports: because every host call answers within the import
//! itself, the engine's futures never wait on anything else, and
//! `futures::executor::block_on` runs each operation to completion in
//! one exported call. No reactor, no poll loop, no wasm-bindgen glue.
//!
//! The data plane is one scratch buffer in the module's linear memory.
//! The host writes everything it has to say through it — response bodies,
//! secrets, journal records, diagnostics — as `[u32 length][bytes]`,
//! little-endian; the module writes results the same way and hands the
//! host strings by pointer and length. See README.md for the tables of
//! status and error codes, which are the ABI's contract and are stable
//! within a major version of this module.

use std::future::Future;
use std::cell::UnsafeCell;
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use futures::executor::block_on;

use serde::Serialize;
use wallet_engine::{
    HttpMethod, CreatedWallet, CreateWalletRequest, ImportWalletRequest, HttpRequest,
    HttpRequestId, JournalCompareExchange, JournalCompareExchangeResult, JournalHostError,
    JournalHostErrorKind, JournalKey, JournalRecord, Network, ProtectedSecretHostError,
    ProtectedSecretHostErrorKind, ProtectedSecretRead, ProtectedSecretRef, ProtectedSecretStore,
    RecoveryPhrase, SecretAccessReason, SendRequest, StatuslessHostError, StatuslessHostErrorKind,
    WalletClient, WalletClientConfig, WalletClientError, WalletDescriptor, WalletLifecycle,
    WalletPlatformHost, WalletStatuslessHost,
};

// ---------------------------------------------------------------------------
// Host imports
// ---------------------------------------------------------------------------

// The Go host implements these. Status codes are documented in README.md;
// 0 always means success with data in the scratch buffer, a positive
// code names an error kind, with a diagnostic string in the scratch.
#[link(wasm_import_module = "host")]
unsafe extern "C" {
    #[link_name = "host_statusless_http"]
    fn host_statusless_http(
        post: i32,
        url_ptr: *const u8,
        url_len: u32,
        body_ptr: *const u8,
        body_len: u32,
        timeout_ms: u32,
    ) -> i32;
    #[link_name = "host_secret_read"]
    fn host_secret_read(
        reason: i32,
        prompt_ptr: *const u8,
        prompt_len: u32,
        ref_ptr: *const u8,
        ref_len: u32,
    ) -> i32;
    #[link_name = "host_secret_store"]
    fn host_secret_store(
        ref_ptr: *const u8,
        ref_len: u32,
        data_ptr: *const u8,
        data_len: u32,
        require_user_presence: i32,
    ) -> i32;
    #[link_name = "host_secret_delete"]
    fn host_secret_delete(ref_ptr: *const u8, ref_len: u32) -> i32;
    #[link_name = "host_journal_load"]
    fn host_journal_load(
        record_id_ptr: *const u8,
        record_id_len: u32,
        slot_ptr: *const u8,
        slot_len: u32,
    ) -> i32;
    #[link_name = "host_journal_compare_exchange"]
    fn host_journal_compare_exchange(mutation_ptr: *const u8, mutation_len: u32) -> i32;
}

// ---------------------------------------------------------------------------
// The scratch buffer: everything the host answers passes through it
// ---------------------------------------------------------------------------

/// Four megabytes, enough for a page of activity or NFT metadata. One
/// host call is in flight at a time — the module is single-threaded.
const SCRATCH_LEN: usize = 4 << 20;

/// The scratch buffer. `Sync` is asserted, not derived: the module is
/// single-threaded, so the buffer is never reached from two threads.
struct Scratch(UnsafeCell<Vec<u8>>);
unsafe impl Sync for Scratch {}

fn scratch() -> &'static mut [u8] {
    static SCRATCH: OnceLock<Scratch> = OnceLock::new();
    let cell = SCRATCH.get_or_init(|| Scratch(UnsafeCell::new(vec![0; SCRATCH_LEN])));
    unsafe { &mut *cell.0.get() }
}

#[unsafe(no_mangle)]
/// The scratch buffer the host writes its answers into.
pub extern "C" fn shim_scratch_ptr() -> *mut u8 {
    scratch().as_mut_ptr()
}

#[unsafe(no_mangle)]
/// The scratch buffer's length in bytes.
pub extern "C" fn shim_scratch_len() -> u32 {
    SCRATCH_LEN as u32
}

/// Reads what the host last wrote into the scratch buffer.
fn take_scratch() -> Vec<u8> {
    let buffer = scratch();
    let len = u32::from_le_bytes([buffer[0], buffer[1], buffer[2], buffer[3]]) as usize;
    if len > buffer.len() - 4 {
        return Vec::new();
    }
    buffer[4..4 + len].to_vec()
}

/// Writes a result the host reads back from the scratch buffer.
fn put_scratch(bytes: &[u8]) -> i32 {
    let buffer = scratch();
    if bytes.len() + 4 > buffer.len() {
        return 3; // too large: a contract violation of the host or caller
    }
    buffer[..4].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
    buffer[4..4 + bytes.len()].copy_from_slice(bytes);
    0
}

// ---------------------------------------------------------------------------
// Engine host traits over the imports
// ---------------------------------------------------------------------------

fn http_kind(code: i32) -> StatuslessHostErrorKind {
    match code {
        1 => StatuslessHostErrorKind::Offline,
        2 => StatuslessHostErrorKind::Timeout,
        3 => StatuslessHostErrorKind::ConnectionLost,
        4 => StatuslessHostErrorKind::PolicyViolation,
        5 => StatuslessHostErrorKind::ResponseTooLarge,
        6 => StatuslessHostErrorKind::Cancelled,
        _ => StatuslessHostErrorKind::Other,
    }
}

fn secret_kind(code: i32) -> ProtectedSecretHostErrorKind {
    match code {
        1 => ProtectedSecretHostErrorKind::NotFound,
        2 => ProtectedSecretHostErrorKind::AuthenticationFailed,
        3 => ProtectedSecretHostErrorKind::Cancelled,
        4 => ProtectedSecretHostErrorKind::Unavailable,
        5 => ProtectedSecretHostErrorKind::PolicyViolation,
        _ => ProtectedSecretHostErrorKind::Other,
    }
}

fn journal_kind(code: i32) -> JournalHostErrorKind {
    // Journal error codes start at 2: 0 is a found record and 1 is the
    // absence of one, and the kinds never overlap them.
    match code {
        2 => JournalHostErrorKind::Unavailable,
        3 => JournalHostErrorKind::CorruptData,
        4 => JournalHostErrorKind::Cancelled,
        _ => JournalHostErrorKind::Other,
    }
}

fn reason_code(reason: SecretAccessReason) -> i32 {
    match reason {
        SecretAccessReason::CreateWallet => 0,
        SecretAccessReason::SignTransfer => 1,
        SecretAccessReason::SignTonConnectProof => 2,
        SecretAccessReason::PrepareKeyRotation => 3,
        SecretAccessReason::EncryptComment => 4,
        SecretAccessReason::DecryptComment => 5,
        SecretAccessReason::RevealRecoveryPhrase => 6,
        SecretAccessReason::DeriveTonConnectSessionKey => 7,
        SecretAccessReason::SignTonConnectData => 8,
    }
}

fn secret_error(code: i32) -> ProtectedSecretHostError {
    ProtectedSecretHostError::Failed {
        kind: secret_kind(code),
        diagnostic: String::from_utf8_lossy(&take_scratch()).into_owned(),
    }
}

fn journal_error(code: i32) -> JournalHostError {
    JournalHostError::Failed {
        kind: journal_kind(code),
        diagnostic: String::from_utf8_lossy(&take_scratch()).into_owned(),
    }
}

fn invalid_journal_response() -> JournalHostError {
    JournalHostError::Failed {
        kind: JournalHostErrorKind::CorruptData,
        diagnostic: "invalid wallet journal response".to_owned(),
    }
}

/// The statusless HTTP host: the Go side carries the request to the
/// provider (in the client, through MTProto's toncenter proxy).
struct HostStatusless;

#[async_trait]
impl WalletStatuslessHost for HostStatusless {
    async fn execute_statusless(
        &self,
        request: HttpRequest,
    ) -> Result<Vec<u8>, StatuslessHostError> {
        let url = request.url.clone();
        let code = unsafe {
            host_statusless_http(
                i32::from(matches!(request.method, HttpMethod::Post)),
                url.as_ptr(),
                url.len() as u32,
                request.body.as_ptr(),
                request.body.len() as u32,
                request.timeout_ms.min(u32::MAX as u64) as u32,
            )
        };
        if code == 0 {
            Ok(take_scratch())
        } else {
            Err(StatuslessHostError::Failed {
                kind: http_kind(code),
                diagnostic: String::from_utf8_lossy(&take_scratch()).into_owned(),
            })
        }
    }

    async fn cancel_statusless(&self, _request_id: HttpRequestId) {
        // The import answers within the call, so there is nothing in
        // flight to cancel: the host drops late answers on its own.
    }
}

/// The platform host: protected secrets and the durable journal, both
/// living in the client's own storage.
struct HostPlatform;

#[async_trait]
impl WalletPlatformHost for HostPlatform {
    async fn read_protected_secret(
        &self,
        request: ProtectedSecretRead,
    ) -> Result<Vec<u8>, ProtectedSecretHostError> {
        let reference = request.secret_ref.value.clone();
        let prompt = request.prompt.clone();
        let code = unsafe {
            host_secret_read(
                reason_code(request.reason),
                prompt.as_ptr(),
                prompt.len() as u32,
                reference.as_ptr(),
                reference.len() as u32,
            )
        };
        if code == 0 {
            Ok(take_scratch())
        } else {
            Err(secret_error(code))
        }
    }

    async fn store_protected_secret(
        &self,
        request: ProtectedSecretStore,
    ) -> Result<(), ProtectedSecretHostError> {
        let reference = request.secret_ref.value.clone();
        let code = unsafe {
            host_secret_store(
                reference.as_ptr(),
                reference.len() as u32,
                request.bytes.as_ptr(),
                request.bytes.len() as u32,
                i32::from(request.require_user_presence),
            )
        };
        if code == 0 {
            Ok(())
        } else {
            Err(secret_error(code))
        }
    }

    async fn delete_protected_secret(
        &self,
        secret_ref: ProtectedSecretRef,
    ) -> Result<(), ProtectedSecretHostError> {
        let reference = secret_ref.value;
        let code = unsafe { host_secret_delete(reference.as_ptr(), reference.len() as u32) };
        if code == 0 {
            Ok(())
        } else {
            Err(secret_error(code))
        }
    }

    async fn load_journal(
        &self,
        key: JournalKey,
    ) -> Result<Option<JournalRecord>, JournalHostError> {
        let code = unsafe {
            host_journal_load(
                key.record_id.as_ptr(),
                key.record_id.len() as u32,
                key.slot.as_ptr(),
                key.slot.len() as u32,
            )
        };
        match code {
            0 => Ok(serde_json::from_slice(&take_scratch())
                .map_err(|_| invalid_journal_response())?),
            1 => Ok(None),
            code => Err(journal_error(code)),
        }
    }

    async fn compare_exchange_journal(
        &self,
        mutation: JournalCompareExchange,
    ) -> Result<JournalCompareExchangeResult, JournalHostError> {
        let json = serde_json::to_vec(&mutation).unwrap_or_default();
        let code = unsafe { host_journal_compare_exchange(json.as_ptr(), json.len() as u32) };
        if code == 0 {
            serde_json::from_slice(&take_scratch()).map_err(|_| invalid_journal_response())
        } else {
            Err(journal_error(code))
        }
    }
}

// ---------------------------------------------------------------------------
// Module state and the exported operations
// ---------------------------------------------------------------------------

struct State {
    lifecycle: Option<Arc<WalletLifecycle>>,
    client: Option<Arc<WalletClient>>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

fn with_state<R>(f: impl FnOnce(&mut State) -> Result<R, String>) -> i32
where
    R: Serialize,
{
    let mut guard = STATE.lock().unwrap_or_else(|poison| poison.into_inner());
    let Some(state) = guard.as_mut() else {
        return 2;
    };
    match f(state) {
        Ok(value) => match serde_json::to_vec(&value) {
            Ok(json) => put_scratch(&json),
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                1
            }
        },
        Err(message) => {
            let _ = put_scratch(message.as_bytes());
            1
        }
    }
}

fn client_error(error: WalletClientError) -> String {
    error.to_string()
}


/// Runs one blocking engine operation against the open client: the given
/// future runs to completion on this thread, because every host callback
/// answers within its import.
fn with_client<R, F, Fut>(f: F) -> impl FnOnce(&mut State) -> Result<R, String>
where
    F: FnOnce(Arc<WalletClient>) -> Fut,
    Fut: Future<Output = Result<R, WalletClientError>>,
{
    move |state: &mut State| {
        let client = state.client.clone().ok_or("no client is open")?;
        let value = block_on(f(client)).map_err(client_error)?;
        Ok(value)
    }
}

#[unsafe(no_mangle)]
/// Initializes the module state. Call once after instantiation.
pub extern "C" fn shim_init() -> i32 {
    let mut guard = STATE.lock().unwrap_or_else(|poison| poison.into_inner());
    if guard.is_none() {
        *guard = Some(State {
            lifecycle: None,
            client: None,
        });
    }
    0
}

#[unsafe(no_mangle)]
/// Creates the wallet lifecycle over the host's protected storage.
pub extern "C" fn shim_lifecycle_new() -> i32 {
    with_state(|state| {
        state.lifecycle = Some(WalletLifecycle::new(Arc::new(HostPlatform)));
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Generates a wallet: the descriptor and the one-shot recovery phrase
/// come back as CreatedWallet JSON in the scratch buffer.
pub unsafe extern "C" fn shim_create_wallet(record_id_ptr: *const u8, record_id_len: u32) -> i32 {
    let record_id = unsafe { str_at(record_id_ptr, record_id_len) };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let created: CreatedWallet = block_on(lifecycle.create_wallet(CreateWalletRequest {
            record_id,
            network: Network::Testnet,
        }))
        .map_err(|error| error.to_string())?;
        Ok(created)
    })
}

#[unsafe(no_mangle)]
/// Imports a wallet from an ImportWalletRequest JSON. The descriptor
/// comes back in the scratch buffer.
pub unsafe extern "C" fn shim_import_wallet(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: ImportWalletRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let descriptor = block_on(lifecycle.import_wallet(request))
            .map_err(|error| error.to_string())?;
        Ok(descriptor)
    })
}

#[unsafe(no_mangle)]
/// Reveals the recovery phrase of a descriptor (after the host's
/// authentication prompt, which the import call carries).
pub unsafe extern "C" fn shim_reveal_recovery_phrase(
    descriptor_ptr: *const u8,
    descriptor_len: u32,
) -> i32 {
    let descriptor: WalletDescriptor =
        match serde_json::from_slice(unsafe { slice_at(descriptor_ptr, descriptor_len) }) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let phrase: RecoveryPhrase = block_on(lifecycle.reveal_recovery_phrase(descriptor))
            .map_err(|error| error.to_string())?;
        Ok(phrase)
    })
}

#[unsafe(no_mangle)]
/// Deletes the protected secret of a descriptor JSON. The application's
/// own metadata stays: the host deletes it.
pub unsafe extern "C" fn shim_delete_wallet(descriptor_ptr: *const u8, descriptor_len: u32) -> i32 {
    let descriptor: WalletDescriptor =
        match serde_json::from_slice(unsafe { slice_at(descriptor_ptr, descriptor_len) }) {
            Ok(descriptor) => descriptor,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        block_on(lifecycle.delete_wallet(descriptor)).map_err(|error| error.to_string())
    })
}

#[unsafe(no_mangle)]
/// Opens a client from a WalletClientConfig JSON. The statusless HTTP
/// import carries the provider requests.
pub unsafe extern "C" fn shim_client_open(config_ptr: *const u8, config_len: u32) -> i32 {
    let config: WalletClientConfig =
        match serde_json::from_slice(unsafe { slice_at(config_ptr, config_len) }) {
            Ok(config) => config,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let client = WalletClient::new_statusless(config, Arc::new(HostStatusless), Arc::new(HostPlatform))
            .map_err(|error| error.to_string())?;
        state.client = Some(client);
        Ok(())
    })
}

#[unsafe(no_mangle)]
/// Refreshes the account and activity from the provider. The update
/// comes back as JSON; read the snapshot for the full state.
pub extern "C" fn shim_client_refresh() -> i32 {
    with_state(with_client(|client| async move { client.refresh().await }))
}

#[unsafe(no_mangle)]
/// Loads the next page of activity.
pub extern "C" fn shim_client_load_more_activity() -> i32 {
    with_state(with_client(|client| async move {
        client.load_more_activity().await
    }))
}

#[unsafe(no_mangle)]
/// Returns the current WalletSnapshot as JSON.
pub extern "C" fn shim_client_snapshot() -> i32 {
    with_state(with_client(|client| async move { client.snapshot() }))
}

#[unsafe(no_mangle)]
/// Signs, journals and submits a transfer described by SendRequest JSON.
pub unsafe extern "C" fn shim_client_send(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: SendRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_client(|client| async move { client.send(request).await }))
}

#[unsafe(no_mangle)]
/// Emulates a transfer without accessing the journal or protected secret.
/// The host reads the full debit from the emulation provider's response.
pub unsafe extern "C" fn shim_client_preview_send(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: wallet_engine::SendPreviewRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let client = state.client.as_ref().ok_or("no client is open")?;
        match block_on(client.preview_send(request)) {
            Ok(_) => Ok("ready"),
            Err(WalletClientError::InsufficientBalance { .. }) => Ok("insufficientFunds"),
            Err(WalletClientError::InsufficientBalanceForFees { .. }) => Ok("insufficientFees"),
            Err(error) => Err(client_error(error)),
        }
    })
}

#[unsafe(no_mangle)]
/// Signs the ordinary and relayed forms using the same sequence and expiration.
pub unsafe extern "C" fn shim_client_prepare_transfer(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: wallet_engine::PrepareTransferRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_client(|client| async move { client.prepare_transfer(request).await }))
}

#[unsafe(no_mangle)]
/// Journals the prepared external BOC before calling the submission host.
pub unsafe extern "C" fn shim_client_send_boc(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: wallet_engine::SendBocRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_client(|client| async move { client.send_boc(request).await }))
}

#[unsafe(no_mangle)]
/// Reconciles the durable send journal with the chain without signing again.
pub extern "C" fn shim_client_resolve_pending() -> i32 {
    with_state(with_client(|client| async move { client.resolve_pending().await }))
}

#[unsafe(no_mangle)]
/// Stops the client. Safe to call more than once.
pub extern "C" fn shim_client_shutdown() -> i32 {
    with_state(with_client(|client| async move { client.shutdown().await }))
}

// ---------------------------------------------------------------------------
// The address utilities of v0.0.1, unchanged
// ---------------------------------------------------------------------------

/// Allocates `len` bytes in the module's linear memory for the host to
/// write an input into. The module never frees: inputs are short-lived and
/// a sandbox is closed when its work is; the real host-import ABI replaces
/// this with a proper allocator.
#[unsafe(no_mangle)]
pub extern "C" fn shim_alloc(len: u32) -> *mut u8 {
    let mut v = Vec::<u8>::with_capacity(len as usize);
    let ptr = v.as_mut_ptr();
    std::mem::forget(v);
    ptr
}

/// Answers whether the string is a valid TON address, 1 or 0.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shim_is_valid_address(ptr: *const u8, len: u32) -> u8 {
    let s = unsafe { str_at(ptr, len) };
    u8::from(wallet_engine::is_valid_ton_address(s))
}

/// Converts the address to its raw 0x... hex form, returning a pointer to a
/// NUL-terminated string in linear memory, or NULL when the input is not a
/// valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shim_convert_to_raw(ptr: *const u8, len: u32) -> *const u8 {
    let s = unsafe { str_at(ptr, len) };
    match wallet_engine::convert_ton_address(s, wallet_engine::TonAddressFormat::Raw) {
        Ok(raw) => {
            let mut bytes = raw.into_bytes();
            bytes.push(0);
            let ptr = bytes.as_mut_ptr();
            std::mem::forget(bytes);
            ptr
        }
        Err(_) => std::ptr::null(),
    }
}

// ---------------------------------------------------------------------------
// Small input helpers
// ---------------------------------------------------------------------------

unsafe fn slice_at(ptr: *const u8, len: u32) -> &'static [u8] {
    unsafe { std::slice::from_raw_parts(ptr, len as usize) }
}

unsafe fn str_at(ptr: *const u8, len: u32) -> String {
    String::from_utf8_lossy(unsafe { slice_at(ptr, len) }).into_owned()
}
