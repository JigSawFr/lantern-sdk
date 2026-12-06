//! Secrets stay out of `Debug` output and out of memory once dropped.
#![allow(clippy::field_reassign_with_default, clippy::unwrap_used)]

use lantern_protocol::generated::{
    AdminPairing, Invitation, PairingCode, PairingRequest, PairingToken,
};
use lantern_protocol::signatures::DeviceKey;

const SECRET: &str = "s3cr3t-value-123";

#[test]
fn a_pairing_token_does_not_print_its_token() {
    let mut t = PairingToken::default();
    t.token = SECRET.to_owned();
    t.scopes = vec!["library:read".to_owned()];
    let shown = format!("{t:?} {t:#?}");
    assert!(!shown.contains(SECRET), "{shown}");
    assert!(shown.contains("library:read"));
}

#[test]
fn an_invitation_and_a_pairing_code_do_not_print_their_code() {
    let mut i = Invitation::default();
    i.code = SECRET.to_owned();
    let mut c = PairingCode::default();
    c.code = SECRET.to_owned();
    let mut a = AdminPairing::default();
    a.code = SECRET.to_owned();
    for shown in [format!("{i:?}"), format!("{c:?}"), format!("{a:?}")] {
        assert!(!shown.contains(SECRET), "{shown}");
    }
}

#[test]
fn a_pairing_request_does_not_print_its_invitation() {
    let mut r = PairingRequest::default();
    r.invitation = Some(SECRET.to_owned());
    assert!(!format!("{r:?}").contains(SECRET));
}

#[test]
fn a_device_key_does_not_print_its_seed() {
    let key = DeviceKey::from_seed([7u8; 32]);
    let seed = key.seed_base64();
    assert!(!format!("{key:?}").contains(&seed));
}

#[cfg(feature = "e2e")]
mod keys {
    use lantern_protocol::e2e::SaveKey;
    use zeroize::ZeroizeOnDrop;

    fn wipes_on_drop<T: ZeroizeOnDrop>() {}

    #[test]
    fn a_save_key_is_wiped_when_dropped() {
        wipes_on_drop::<SaveKey>();
    }

    #[test]
    fn save_keys_compare_by_value() {
        let a = SaveKey::from_bytes(&[1u8; 32]).unwrap();
        let b = SaveKey::from_bytes(&[1u8; 32]).unwrap();
        let c = SaveKey::from_bytes(&[2u8; 32]).unwrap();
        assert_eq!(a, b);
        assert_ne!(a, c);
    }
}
