use std::fmt;

/// Everything that can go wrong at the trust boundary.
#[derive(Debug)]
pub enum Error {
    /// Token is not shaped like a token.
    Malformed(&'static str),
    /// Key material the caller supplied is wrong.
    BadKey(&'static str),
    /// Signature does not verify against the public key.
    BadSignature,
    /// `exp` is in the past.
    Expired,
    /// Token is bound to a different machine.
    WrongMachine,
    /// JSON did not parse.
    Json(serde_json::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Malformed(why) => write!(out, "malformed token: {why}"),
            Error::BadKey(why) => write!(out, "bad key: {why}"),
            Error::BadSignature => write!(out, "signature does not verify"),
            Error::Expired => write!(out, "token expired"),
            Error::WrongMachine => write!(out, "token is bound to another machine"),
            Error::Json(error) => write!(out, "claims: {error}"),
        }
    }
}

impl std::error::Error for Error {}

impl From<serde_json::Error> for Error {
    fn from(value: serde_json::Error) -> Self {
        Error::Json(value)
    }
}

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    /// Stable code for the C ABI and for logging. Positive numbers, so a caller
    /// can compare without needing the Rust enum.
    pub fn code(&self) -> i32 {
        match self {
            Error::Malformed(_) => 1,
            Error::BadKey(_) => 2,
            Error::BadSignature => 3,
            Error::Expired => 4,
            Error::WrongMachine => 5,
            Error::Json(_) => 6,
        }
    }
}
