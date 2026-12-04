use super::*;

#[test]
fn service_configuration_comes_only_from_yaml() {
    let cli = Cli::try_parse_from(["authguard", "-c", "custom.yaml", "authn"]).unwrap();
    assert_eq!(cli.config, PathBuf::from("custom.yaml"));
    assert!(matches!(cli.command, Command::Authn));
    assert!(Cli::try_parse_from(["authguard", "authn", "--bind", "127.0.0.1:8090"]).is_err());
    assert!(Cli::try_parse_from(["authguard", "authz", "--port", "8090"]).is_err());
    assert!(Cli::try_parse_from(["authguard", "console", "--endpoint", "http://localhost:8080"])
        .is_err());
    assert!(Cli::try_parse_from(["authguard", "console", "--token", "secret"]).is_err());
}
