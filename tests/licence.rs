use sealkit::{hwid, token, Error};

#[test]
fn round_trip() {
    let seed = token::new_seed();
    let public = token::public_key(&seed).unwrap();
    let machine = "0123456789abcdef0123456789abcdef";

    let claims = token::Claims::new("KEY-1", machine, 2_000_000_000, "pro");
    let signed = token::issue(&seed, &claims).unwrap();

    let back = token::verify(&public, &signed, machine, 1_700_000_000, 0).unwrap();
    assert_eq!(back.key, "KEY-1");
    assert_eq!(back.tier, "pro");
}

#[test]
fn rejects_other_machine() {
    let seed = token::new_seed();
    let public = token::public_key(&seed).unwrap();
    let signed = token::issue(
        &seed,
        &token::Claims::new("KEY-1", "aaaa", 2_000_000_000, "pro"),
    )
    .unwrap();

    let error = token::verify(&public, &signed, "bbbb", 1_700_000_000, 0).unwrap_err();
    assert!(matches!(error, Error::WrongMachine));
}

#[test]
fn rejects_expired_and_honours_skew() {
    let seed = token::new_seed();
    let public = token::public_key(&seed).unwrap();
    let signed = token::issue(&seed, &token::Claims::new("KEY-1", "", 1_000, "basic")).unwrap();

    assert!(matches!(
        token::verify(&public, &signed, "", 1_001, 0),
        Err(Error::Expired)
    ));
    assert!(token::verify(&public, &signed, "", 1_001, 10).is_ok());
}

#[test]
fn rejects_tampering() {
    let seed = token::new_seed();
    let public = token::public_key(&seed).unwrap();
    let signed = token::issue(&seed, &token::Claims::new("KEY-1", "", 2_000_000_000, "pro")).unwrap();

    // Flip one character in the claims segment.
    let mut bytes: Vec<u8> = signed.into_bytes();
    bytes[0] = if bytes[0] == b'e' { b'f' } else { b'e' };
    let tampered = String::from_utf8(bytes).unwrap();

    assert!(token::verify(&public, &tampered, "", 1_700_000_000, 0).is_err());
}

#[test]
fn rejects_foreign_signature() {
    let seed = token::new_seed();
    let other = token::new_seed();
    let public = token::public_key(&other).unwrap();
    let signed = token::issue(&seed, &token::Claims::new("KEY-1", "", 2_000_000_000, "pro")).unwrap();

    let error = token::verify(&public, &signed, "", 1_700_000_000, 0).unwrap_err();
    assert!(matches!(error, Error::BadSignature));
}

#[test]
fn unbound_token_runs_anywhere() {
    let seed = token::new_seed();
    let public = token::public_key(&seed).unwrap();
    let signed = token::issue(&seed, &token::Claims::new("K", "", 2_000_000_000, "")).unwrap();
    assert!(token::verify(&public, &signed, "whatever", 1_700_000_000, 0).is_ok());
}

#[test]
fn machine_id_is_stable_and_sized() {
    let first = hwid::machine_id();
    let second = hwid::machine_id();
    assert_eq!(first, second);
    if !first.is_empty() {
        assert_eq!(first.len(), 32);
        assert!(first.chars().all(|c| c.is_ascii_hexdigit()));
    }
}
