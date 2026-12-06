use super::*;

#[test]
fn accepts_only_base64_cryptographic_material() {
    assert_eq!(
        material_bytes(&STANDARD.encode(b"configured bytes")).unwrap(),
        Some(b"configured bytes".to_vec())
    );
    assert!(material_bytes("not base64!").is_err());
    assert_eq!(material_bytes("").unwrap(), None);
}
