//! Sealkit — offline licence tokens bound to a machine.
//!
//! The whole idea is that the application can answer "may I run?" without a
//! network round trip and without shipping the signing key. It holds a public
//! key, which verifies but cannot create tokens.
//!
//! ```
//! use sealkit::{token, hwid};
//!
//! let seed = token::new_seed();
//! let public = token::public_key(&seed).unwrap();
//! let machine = hwid::machine_id();
//!
//! let token = token::issue(&seed, &token::Claims::new("BUYER-KEY-1", &machine, 4_000_000_000, "pro")).unwrap();
//! let claims = token::verify(&public, &token, &machine, 1_700_000_000, 0).unwrap();
//! assert_eq!(claims.tier, "pro");
//! ```

pub mod error;
pub mod hwid;
pub mod token;

#[cfg(not(target_arch = "wasm32"))]
pub mod capi;

pub use error::{Error, Result};
pub use token::{issue, public_key, verify, Claims};
