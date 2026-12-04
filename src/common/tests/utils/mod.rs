use super::*;

#[test]
fn canonical_values_are_bounded_and_trimmed() {
    assert!(validate_canonical("P123", "principal_id").is_ok());
    assert!(validate_canonical(" P123", "principal_id").is_err());
    assert!(validate_canonical("P\n123", "principal_id").is_err());
}

#[test]
fn database_identifiers_are_native_uuid_v7() {
    let first = crate::utils::new_id();
    let second = crate::utils::new_id();
    let parsed = crate::utils::parse_id(&first).unwrap();
    assert_eq!(parsed.get_version_num(), 7);
    assert_eq!(parsed.as_bytes().len(), 16);
    assert_ne!(first, second);
    for invalid in [
        "role-reader",
        "00000000-0000-0000-0000-000000000000",
        "550e8400-e29b-41d4-a716-446655440000",
    ] {
        assert!(crate::utils::parse_id(invalid).is_err());
    }
}
