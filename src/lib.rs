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
    TonConnectAccountInfo, TonConnectConnectErrorCode, TonConnectDevice, TonConnectDevicePlatform,
    TonConnectDerivedSession, TonConnectDerivedSessionRequest, TonConnectProofReply,
    TonConnectProofSignRequest, TonConnectProofSignature, WalletClient, WalletClientConfig,
    WalletClientError, WalletDescriptor, WalletLifecycle, WalletPlatformHost, WalletStatuslessHost,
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
    // One TON Connect session derived from the wallet key: held between
    // its derivation and the last packet of the connect it serves.
    ton_connect: Option<Arc<TonConnectDerivedSession>>,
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
            ton_connect: None,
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
// TON Connect: the connect of a dApp the host's user is asked about
// ---------------------------------------------------------------------------

/// The account of a connect event, the engine's TonConnectAccountInfo with
/// camelCase names.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectAccount {
    address: String,
    network: String,
    wallet_state_init: String,
    public_key: Vec<u8>,
}

/// The ownership proof of a connect event, as the host hands the signature
/// back: the engine's TonConnectProofReply with camelCase names.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectProof {
    timestamp: u64,
    domain: String,
    payload: String,
    signature: Vec<u8>,
}

/// One connect event to seal: the account, the proof when the dApp asked for
/// one, and the device the wallet advertises.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSealRequest {
    event_id: u64,
    account: TonConnectAccount,
    proof: Option<TonConnectProof>,
    device_platform: String,
    device_app_name: String,
    device_app_version: String,
}

/// A failed connection to seal: the protocol code and its message.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSealErrorRequest {
    event_id: u64,
    code: String,
    message: String,
}

/// The server's challenge to the session key, as bytes.
#[derive(serde::Deserialize)]
struct TonConnectChallengeRequest {
    challenge: Vec<u8>,
}

/// The session to derive: the engine's request type carries no serde,
/// so the host's JSON names it here.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectDeriveRequest {
    descriptor: WalletDescriptor,
    dapp_client_id: String,
    nonce: Vec<u8>,
}

fn ton_connect_platform(name: &str) -> Result<TonConnectDevicePlatform, String> {
    match name {
        "iphone" => Ok(TonConnectDevicePlatform::Iphone),
        "ipad" => Ok(TonConnectDevicePlatform::Ipad),
        "android" => Ok(TonConnectDevicePlatform::Android),
        "windows" => Ok(TonConnectDevicePlatform::Windows),
        "mac" => Ok(TonConnectDevicePlatform::Mac),
        "linux" => Ok(TonConnectDevicePlatform::Linux),
        "browser" => Ok(TonConnectDevicePlatform::Browser),
        _ => Err("unknown TON Connect device platform".to_owned()),
    }
}

fn ton_connect_error_code(code: &str) -> Result<TonConnectConnectErrorCode, String> {
    match code {
        "manifestNotFound" => Ok(TonConnectConnectErrorCode::ManifestNotFound),
        "manifestContent" => Ok(TonConnectConnectErrorCode::ManifestContent),
        "userDeclined" => Ok(TonConnectConnectErrorCode::UserDeclined),
        _ => Err("unknown TON Connect error code".to_owned()),
    }
}

/// Runs one blocking operation against the derived session in the state.
fn with_ton_connect<R>(
    f: impl FnOnce(Arc<TonConnectDerivedSession>) -> Result<R, String>,
) -> impl FnOnce(&mut State) -> Result<R, String> {
    move |state: &mut State| {
        let session = state.ton_connect.clone().ok_or("no TON Connect session")?;
        f(session)
    }
}

#[unsafe(no_mangle)]
/// Returns the account material of a descriptor: address, network, the
/// wallet StateInit BoC and the anchor public key. Reads no secret.
pub unsafe extern "C" fn shim_ton_connect_account(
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
        lifecycle
            .ton_connect_account(descriptor)
            .map_err(|error| error.to_string())
    })
}

#[unsafe(no_mangle)]
/// Signs the dApp's ton_proof challenge with the current signing key,
/// after the host's authentication prompt.
pub unsafe extern "C" fn shim_ton_connect_sign_proof(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: TonConnectProofSignRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let signature: TonConnectProofSignature =
            block_on(lifecycle.sign_ton_connect_proof(request))
                .map_err(|error| error.to_string())?;
        Ok(signature)
    })
}

#[unsafe(no_mangle)]
/// Derives the session key pair of one dApp session and holds the session
/// in the state. Answers with the session's public key (the wallet's client
/// id) and the signing public key it was derived from.
pub unsafe extern "C" fn shim_ton_connect_derive_session(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let host_request: TonConnectDeriveRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    let request = TonConnectDerivedSessionRequest {
        descriptor: host_request.descriptor,
        dapp_client_id: host_request.dapp_client_id,
        nonce: host_request.nonce,
    };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let session = block_on(lifecycle.derive_ton_connect_session(request))
            .map_err(|error| error.to_string())?;
        let answer = serde_json::json!({
            "clientId": session.public_key_hex(),
            "signingPublicKey": session.signing_public_key(),
        });
        state.ton_connect = Some(session);
        Ok(answer)
    })
}

#[unsafe(no_mangle)]
/// Opens the server's challenge to the session key: the 104 bytes it sealed
/// to the session under an ephemeral key, answering with the 32-byte proof.
pub unsafe extern "C" fn shim_ton_connect_challenge(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: TonConnectChallengeRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let answer = session
            .open_challenge(request.challenge)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "answer": answer }))
    }))
}

#[unsafe(no_mangle)]
/// Seals a successful connect event to the dApp: the account with the
/// proof's public key when a proof was signed, the proof itself, and the
/// device. Answers with the sealed bytes.
pub unsafe extern "C" fn shim_ton_connect_seal(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: TonConnectSealRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let platform = ton_connect_platform(&request.device_platform)?;
        let account = TonConnectAccountInfo {
            address: request.account.address,
            network: request.account.network,
            wallet_state_init: request.account.wallet_state_init,
            public_key: request.account.public_key,
        };
        let proof = match &request.proof {
            Some(proof) => Some(TonConnectProofReply {
                timestamp: proof.timestamp,
                domain: proof.domain.clone(),
                payload: proof.payload.clone(),
                signature: proof.signature.clone(),
            }),
            None => None,
        };
        let device = TonConnectDevice {
            platform,
            app_name: request.device_app_name,
            app_version: request.device_app_version,
        };
        let body = session
            .encrypt_connect_event(request.event_id, account, proof, device)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "body": body }))
    }))
}

#[unsafe(no_mangle)]
/// Seals a failed-connection event for the dApp: the refusal the user
/// made, or the manifest's failure.
pub unsafe extern "C" fn shim_ton_connect_seal_error(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: TonConnectSealErrorRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let code = ton_connect_error_code(&request.code)?;
        let body = session
            .encrypt_connect_error(request.event_id, code, request.message)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "body": body }))
    }))
}

#[unsafe(no_mangle)]
/// Drops the held TON Connect session. The key material is gone with it.
pub extern "C" fn shim_ton_connect_drop_session() -> i32 {
    with_state(|state| {
        state.ton_connect = None;
        Ok(())
    })
}

// ---------------------------------------------------------------------------
// TON Connect: the requests of a connected dApp
// ---------------------------------------------------------------------------

/// One decrypted dApp request, the engine's TonConnectIncomingRequest with
/// camelCase names. The send request is the engine's own SendRequest JSON,
/// so the host signs and submits it the way it signs its own transfers.
#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectDecryptedRequest {
    kind: &'static str,
    id: String,
    method: String,
    /// The id as a signed 64-bit value when it is a canonical decimal, else
    /// absent: the host refuses to answer a request whose id is not one.
    request_id: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    send: Option<wallet_engine::SendRequest>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sign_data: Option<TonConnectSignDataWire>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error_message: Option<String>,
}

/// The data of one signData request, as it crosses the ABI. The engine's
/// own record carries no serde, so the shim mirrors it; the payload is
/// exactly what the dApp sent.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSignDataWire {
    payload: TonConnectSignDataPayloadWire,
    network: Option<String>,
    from: Option<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase", tag = "kind")]
enum TonConnectSignDataPayloadWire {
    Text { text: String },
    Binary { bytes: String },
    Cell { schema: String, cell: String },
}

/// A signed signData request, as it crosses the ABI back and forth between
/// the signing and the sealing call.
#[derive(serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSignedDataWire {
    request: TonConnectSignDataWire,
    domain: String,
    timestamp: u64,
    signature: Vec<u8>,
    public_key: Vec<u8>,
}

/// The request to decrypt: the raw `nonce || box` bytes the server relayed,
/// and the current Unix time the request's validity is checked against.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectDecryptRequest {
    body: Vec<u8>,
    now: u64,
}

/// The session to restore, as the host stored it at the connect: the
/// engine's key-pair JSON and the public fields of the session.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectRestoreRequest {
    persisted: String,
    dapp_client_id: String,
    signing_public_key: Vec<u8>,
    address: String,
    network: String,
}

/// The response to seal to the dApp: the request id and what answers it —
/// the signed BoC of a sendTransaction, or the signed data of a signData.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSealResponseRequest {
    request_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_boc: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    signed_data: Option<TonConnectSignedDataWire>,
}

/// The refusal of one request: the protocol's RPC error.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSealRequestError {
    request_id: String,
    code: String,
    message: String,
}

/// The signData request to sign: the wallet whose key signs, the decoded
/// request, the domain the user approved, and the Unix signing time.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectSignDataSign {
    descriptor: WalletDescriptor,
    request: TonConnectSignDataWire,
    domain: String,
    timestamp: u64,
}

fn ton_connect_rpc_error_code(code: &str) -> Result<wallet_engine::TonConnectRpcErrorCode, String> {
    match code {
        "unknown" => Ok(wallet_engine::TonConnectRpcErrorCode::Unknown),
        "badRequest" => Ok(wallet_engine::TonConnectRpcErrorCode::BadRequest),
        "unknownApp" => Ok(wallet_engine::TonConnectRpcErrorCode::UnknownApp),
        "userDeclined" => Ok(wallet_engine::TonConnectRpcErrorCode::UserDeclined),
        "methodNotSupported" => Ok(wallet_engine::TonConnectRpcErrorCode::MethodNotSupported),
        _ => Err("unknown TON Connect RPC error code".to_owned()),
    }
}

fn sign_data_wire(request: wallet_engine::TonConnectSignDataRequest) -> TonConnectSignDataWire {
    let payload = match request.payload {
        wallet_engine::TonConnectSignDataPayload::Text { text } => {
            TonConnectSignDataPayloadWire::Text { text }
        }
        wallet_engine::TonConnectSignDataPayload::Binary { bytes } => {
            TonConnectSignDataPayloadWire::Binary { bytes }
        }
        wallet_engine::TonConnectSignDataPayload::Cell { schema, cell } => {
            TonConnectSignDataPayloadWire::Cell { schema, cell }
        }
    };
    TonConnectSignDataWire {
        payload,
        network: request.network,
        from: request.from,
    }
}

fn sign_data_engine(wire: TonConnectSignDataWire) -> wallet_engine::TonConnectSignDataRequest {
    let payload = match wire.payload {
        TonConnectSignDataPayloadWire::Text { text } => {
            wallet_engine::TonConnectSignDataPayload::Text { text }
        }
        TonConnectSignDataPayloadWire::Binary { bytes } => {
            wallet_engine::TonConnectSignDataPayload::Binary { bytes }
        }
        TonConnectSignDataPayloadWire::Cell { schema, cell } => {
            wallet_engine::TonConnectSignDataPayload::Cell { schema, cell }
        }
    };
    wallet_engine::TonConnectSignDataRequest {
        payload,
        network: wire.network,
        from: wire.from,
    }
}

#[unsafe(no_mangle)]
/// Decrypts and validates one request the server relayed: the raw
/// `nonce || box` bytes sealed to the session key. Answers with the
/// request's id, its kind, and its data — a sendTransaction as the
/// engine's own SendRequest JSON, a signData as its payload, a
/// disconnect or an unsupported method with the error to answer it.
pub unsafe extern "C" fn shim_ton_connect_decrypt_request(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectDecryptRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let decrypted = session
            .decrypt_request(request.body, request.now)
            .map_err(|error| error.to_string())?;
        let (kind, id, method, send, sign_data, error_code, error_message) = match decrypted
            .request
        {
            wallet_engine::TonConnectIncomingRequest::SendTransaction { id, method, request } => (
                "sendTransaction",
                id,
                method,
                Some(request),
                None,
                None,
                None,
            ),
            wallet_engine::TonConnectIncomingRequest::SignData { id, method, request } => (
                "signData",
                id,
                method,
                None,
                Some(sign_data_wire(request)),
                None,
                None,
            ),
            wallet_engine::TonConnectIncomingRequest::Disconnect { id, method } => {
                ("disconnect", id, method, None, None, None, None)
            }
            wallet_engine::TonConnectIncomingRequest::Unsupported {
                id,
                method,
                error_code,
                error_message,
            } => {
                let code = match error_code {
                    wallet_engine::TonConnectRpcErrorCode::Unknown => "unknown",
                    wallet_engine::TonConnectRpcErrorCode::BadRequest => "badRequest",
                    wallet_engine::TonConnectRpcErrorCode::UnknownApp => "unknownApp",
                    wallet_engine::TonConnectRpcErrorCode::UserDeclined => "userDeclined",
                    wallet_engine::TonConnectRpcErrorCode::MethodNotSupported => {
                        "methodNotSupported"
                    }
                };
                ("unsupported", id, method, None, None, Some(code.to_owned()), Some(error_message))
            }
            wallet_engine::TonConnectIncomingRequest::SignMessage { .. } => (
                "unsupported",
                String::new(),
                String::new(),
                None,
                None,
                Some("methodNotSupported".to_owned()),
                Some("Method is not supported".to_owned()),
            ),
        };
        Ok(TonConnectDecryptedRequest {
            kind,
            id,
            method,
            request_id: decrypted.request_id,
            send,
            sign_data,
            error_code,
            error_message,
        })
    }))
}

#[unsafe(no_mangle)]
/// Signs one signData request with the wallet's current signing key, after
/// the host's authentication prompt. Answers with the signed data the
/// success response is sealed with.
pub unsafe extern "C" fn shim_ton_connect_sign_data(request_ptr: *const u8, request_len: u32) -> i32 {
    let request: TonConnectSignDataSign =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let lifecycle = state.lifecycle.clone().ok_or("no lifecycle")?;
        let signed: wallet_engine::TonConnectSignedData =
            block_on(lifecycle.sign_ton_connect_data(
                wallet_engine::TonConnectSignDataSignRequest {
                    descriptor: request.descriptor,
                    request: sign_data_engine(request.request),
                    domain: request.domain,
                    timestamp: request.timestamp,
                },
            ))
            .map_err(|error| error.to_string())?;
        Ok(TonConnectSignedDataWire {
            request: sign_data_wire(signed.request),
            domain: signed.domain,
            timestamp: signed.timestamp,
            signature: signed.signature,
            public_key: signed.public_key,
        })
    })
}

#[unsafe(no_mangle)]
/// Seals the response to one request: the signed BoC of an accepted
/// sendTransaction, or the signed data of an accepted signData. Answers
/// with the sealed bytes the server relays to the dApp.
pub unsafe extern "C" fn shim_ton_connect_seal_response(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectSealResponseRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let body = match (request.signed_boc, request.signed_data) {
            (Some(boc), _) => session
                .encrypt_send_success(request.request_id, boc)
                .map_err(|error| error.to_string())?,
            (None, Some(data)) => session
                .encrypt_sign_data_success(
                    request.request_id,
                    wallet_engine::TonConnectSignedData {
                        request: sign_data_engine(data.request),
                        domain: data.domain,
                        timestamp: data.timestamp,
                        signature: data.signature,
                        public_key: data.public_key,
                    },
                )
                .map_err(|error| error.to_string())?,
            (None, None) => {
                return Err("nothing to seal into a TON Connect response".to_owned())
            }
        };
        Ok(serde_json::json!({ "body": body }))
    }))
}

#[unsafe(no_mangle)]
/// Seals the response of a dApp-initiated disconnect: an empty result.
pub unsafe extern "C" fn shim_ton_connect_seal_disconnect(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectSealResponseRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let body = session
            .encrypt_disconnect_success(request.request_id)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "body": body }))
    }))
}

#[unsafe(no_mangle)]
/// Seals the refusal of one request: the protocol's RPC error, named by
/// its ABI code, with the message the dApp reads.
pub unsafe extern "C" fn shim_ton_connect_seal_request_error(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectSealRequestError =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let code = ton_connect_rpc_error_code(&request.code)?;
        let body = session
            .encrypt_error(request.request_id, code, request.message)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "body": body }))
    }))
}

/// The wallet-initiated disconnect event to seal, under the event id the
/// server issued for it.
#[derive(serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct TonConnectDisconnectEvent {
    event_id: u64,
}

#[unsafe(no_mangle)]
/// Seals the wallet-initiated disconnect event, under the event id the
/// server issued for it: how the dApp learns the wallet went, not that it
/// stopped answering.
pub unsafe extern "C" fn shim_ton_connect_seal_disconnect_event(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectDisconnectEvent =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(with_ton_connect(|session| {
        let body = session
            .encrypt_disconnect_event(request.event_id)
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "body": body }))
    }))
}

#[unsafe(no_mangle)]
/// Answers the held session's key pair as the engine's JSON, for the host
/// to keep in its protected storage when the user chose to keep it. The
/// host combines it with the public fields it already has — the dApp client
/// id, the signing public key, the account's address and network — into
/// what shim_ton_connect_restore_session takes back.
pub extern "C" fn shim_ton_connect_export_session() -> i32 {
    with_state(with_ton_connect(|session| {
        let persisted = session
            .persisted_keypair_json()
            .map_err(|error| error.to_string())?;
        Ok(serde_json::json!({ "persisted": persisted }))
    }))
}

#[unsafe(no_mangle)]
/// Restores a session the host stored at the connect, and holds it in the
/// state. Reads no protected secret: the key pair the host hands is the
/// session's own.
pub unsafe extern "C" fn shim_ton_connect_restore_session(
    request_ptr: *const u8,
    request_len: u32,
) -> i32 {
    let request: TonConnectRestoreRequest =
        match serde_json::from_slice(unsafe { slice_at(request_ptr, request_len) }) {
            Ok(request) => request,
            Err(error) => {
                let _ = put_scratch(error.to_string().as_bytes());
                return 1;
            }
        };
    with_state(|state| {
        let session = wallet_engine::TonConnectDerivedSession::restore(
            request.persisted,
            request.dapp_client_id,
            request.signing_public_key,
            request.address,
            request.network,
        )
        .map_err(|error| error.to_string())?;
        state.ton_connect = Some(session);
        Ok(())
    })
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
