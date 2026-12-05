use super::*;

#[test]
fn base64_material_has_priority_without_silent_fallback() {
    let path = std::env::temp_dir().join(format!("authguard-material-{}", uuid::Uuid::now_v7()));
    std::fs::write(&path, b"file bytes").unwrap();
    let file = path.to_str().unwrap();
    assert_eq!(
        material_bytes(&STANDARD.encode(b"base64 bytes"), file).unwrap(),
        Some(b"base64 bytes".to_vec())
    );
    assert_eq!(material_bytes("", file).unwrap(), Some(b"file bytes".to_vec()));
    assert!(material_bytes("not base64!", file).is_err());
    assert_eq!(material_bytes("", "").unwrap(), None);
    std::fs::remove_file(path).unwrap();
}
