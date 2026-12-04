use super::IdentityNormalizer;

#[test]
fn supports_only_bounded_json_paths() {
    assert!(IdentityNormalizer::validate_json_path("$.users[?(@.primary)].id").is_err());
    assert!(IdentityNormalizer::validate_json_path("$.data.user.id").is_ok());
}
