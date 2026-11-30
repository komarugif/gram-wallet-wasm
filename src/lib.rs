// SPDX-License-Identifier: MIT OR Apache-2.0
//
// The C-ABI shim in this repository is new code; the wallet-engine it
// builds is upstream's (i582/wallet-engine), under its own MIT OR
// Apache-2.0 licenses.

//! A C-ABI shim over wallet-engine's address utilities: the surface the
//! KomaruGram-Go sandbox drives for its Money (Gram Wallet) integration.
//!
//! Everything takes pointers into the module's own exported linear memory:
//! the host writes the input through shim_alloc, calls the function, and
//! reads the result back from the returned pointer. Results are NUL-terminated
//! UTF-8 strings, NULL when the call failed.

use wallet_engine::{convert_ton_address, is_valid_ton_address, TonAddressFormat};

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
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let s = String::from_utf8_lossy(bytes).into_owned();
    u8::from(is_valid_ton_address(s))
}

/// Converts the address to its raw 0x... hex form, returning a pointer to a
/// NUL-terminated string in linear memory, or NULL when the input is not a
/// valid address.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn shim_convert_to_raw(ptr: *const u8, len: u32) -> *const u8 {
    let bytes = unsafe { std::slice::from_raw_parts(ptr, len as usize) };
    let s = String::from_utf8_lossy(bytes).into_owned();
    match convert_ton_address(s, TonAddressFormat::Raw) {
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
