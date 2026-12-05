//! Machine fingerprint.
//!
//! Two anchors, hashed together:
//!
//! * `HKLM\SOFTWARE\Microsoft\Cryptography\MachineGuid` — written at install and
//!   stable for the life of the Windows installation.
//! * the CPU brand string — changes when the machine is rebuilt, which is the
//!   behaviour we want: a key should not follow the buyer to a new computer.
//!
//! If neither can be read the function returns an empty string. Callers treat
//! that as a failure; hashing "nothing" would give every such machine the same
//! id, which is worse than refusing.

use sha2::{Digest, Sha256};

/// 32 hex characters, or empty when nothing stable was readable.
pub fn machine_id() -> String {
    let mut hasher = Sha256::new();
    let mut fed = false;

    if let Some(guid) = machine_guid() {
        hasher.update(b"guid:");
        hasher.update(guid.as_bytes());
        fed = true;
    }

    if let Some(cpu) = cpu_brand() {
        hasher.update(b"cpu:");
        hasher.update(cpu.as_bytes());
        fed = true;
    }

    if !fed {
        return String::new();
    }

    let digest = hasher.finalize();
    hex::encode(&digest[..16])
}

#[cfg(windows)]
fn machine_guid() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(r"SOFTWARE\Microsoft\Cryptography", KEY_READ)
        .ok()?;
    let value: String = key.get_value("MachineGuid").ok()?;
    let value = value.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(windows)]
fn cpu_brand() -> Option<String> {
    use winreg::enums::{HKEY_LOCAL_MACHINE, KEY_READ};
    use winreg::RegKey;

    let key = RegKey::predef(HKEY_LOCAL_MACHINE)
        .open_subkey_with_flags(
            r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
            KEY_READ,
        )
        .ok()?;
    let value: String = key.get_value("ProcessorNameString").ok()?;
    let value = value.trim().to_string();
    if value.is_empty() {
        None
    } else {
        Some(value)
    }
}

#[cfg(not(windows))]
fn machine_guid() -> Option<String> {
    None
}

#[cfg(not(windows))]
fn cpu_brand() -> Option<String> {
    None
}
