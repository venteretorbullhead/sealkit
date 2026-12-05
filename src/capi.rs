//! C ABI.
//!
//! Four functions, all returning `i32`. Zero means success; a positive value is
//! the error code from [`crate::error::Error::code`]; a negative value means the
//! call itself was wrong (null pointer, output buffer too small).
//!
//! Every string is UTF-8 and NUL terminated. Output buffers are written only on
//! success, and never truncated: a buffer that is too small is an error, not a
//! half-written token.

use core::ffi::{c_char, c_int};
use std::ffi::{CStr, CString};

use crate::token::{self, Claims};

const NULL_ARG: c_int = -1;
const BUFFER_SMALL: c_int = -2;

unsafe fn as_str<'a>(pointer: *const c_char) -> Option<&'a str> {
    if pointer.is_null() {
        return None;
    }
    CStr::from_ptr(pointer).to_str().ok()
}

unsafe fn put(out: *mut c_char, cap: u32, value: &str) -> c_int {
    if out.is_null() {
        return NULL_ARG;
    }
    let bytes = value.as_bytes();
    if bytes.len() + 1 > cap as usize {
        return BUFFER_SMALL;
    }
    core::ptr::copy_nonoverlapping(bytes.as_ptr(), out as *mut u8, bytes.len());
    *out.add(bytes.len()) = 0;
    0
}

/// Write this machine's fingerprint into `out`. Empty id is an error: it means
/// the caller cannot bind a licence here.
#[no_mangle]
pub unsafe extern "C" fn sealkit_machine_id(out: *mut c_char, cap: u32) -> c_int {
    let id = crate::hwid::machine_id();
    if id.is_empty() {
        return 7;
    }
    put(out, cap, &id)
}

/// Derive the public key from a seed, so the key can be printed once at build
/// time and shipped inside the application.
#[no_mangle]
pub unsafe extern "C" fn sealkit_public_key(seed_hex: *const c_char, out: *mut c_char, cap: u32) -> c_int {
    let Some(seed) = as_str(seed_hex) else {
        return NULL_ARG;
    };
    match token::public_key(seed) {
        Ok(key) => put(out, cap, &key),
        Err(error) => error.code(),
    }
}

/// Sign a licence. This belongs on the seller's machine or a server, never in
/// the application that is being licensed.
#[no_mangle]
pub unsafe extern "C" fn sealkit_issue(
    seed_hex: *const c_char,
    key: *const c_char,
    hwid: *const c_char,
    exp: i64,
    tier: *const c_char,
    out: *mut c_char,
    cap: u32,
) -> c_int {
    let (Some(seed), Some(key), Some(hwid), Some(tier)) = (
        as_str(seed_hex),
        as_str(key),
        as_str(hwid),
        as_str(tier),
    ) else {
        return NULL_ARG;
    };

    let claims = Claims::new(key, hwid, exp, tier);
    match token::issue(seed, &claims) {
        Ok(token) => put(out, cap, &token),
        Err(error) => error.code(),
    }
}

/// Verify a token. On success the tier is copied to `tier_out` (pass null to
/// skip it) and the call returns zero.
#[no_mangle]
pub unsafe extern "C" fn sealkit_verify(
    token_text: *const c_char,
    public_hex: *const c_char,
    hwid: *const c_char,
    now: i64,
    skew: i64,
    tier_out: *mut c_char,
    tier_cap: u32,
) -> c_int {
    let (Some(token_text), Some(public_hex), Some(hwid)) =
        (as_str(token_text), as_str(public_hex), as_str(hwid))
    else {
        return NULL_ARG;
    };

    match token::verify(public_hex, token_text, hwid, now, skew) {
        Ok(claims) => {
            if !tier_out.is_null() {
                let written = put(tier_out, tier_cap, &claims.tier);
                if written != 0 {
                    return written;
                }
            }
            0
        }
        Err(error) => error.code(),
    }
}

/// Readable name for a code, for logging. Returns a pointer to a static string.
#[no_mangle]
pub extern "C" fn sealkit_strerror(code: c_int) -> *const c_char {
    let text: &str = match code {
        0 => "ok\0",
        1 => "malformed token\0",
        2 => "bad key\0",
        3 => "signature does not verify\0",
        4 => "token expired\0",
        5 => "token is bound to another machine\0",
        6 => "claims did not parse\0",
        7 => "machine id unavailable\0",
        -1 => "null argument\0",
        -2 => "output buffer too small\0",
        _ => "unknown\0",
    };
    text.as_ptr() as *const c_char
}

/// Free function kept for symmetry with other FFI crates; nothing here returns
/// heap memory, so this exists only so a caller can link against it.
#[no_mangle]
pub unsafe extern "C" fn sealkit_free_string(pointer: *mut c_char) {
    if pointer.is_null() {
        return;
    }
    let _ = CString::from_raw(pointer);
}
