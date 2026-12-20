use super::*;

#[test]
fn service_configuration_uses_yaml_and_an_optional_env_file() {
    let cli = Cli::try_parse_from(["authguard", "-E", "login.env", "-c", "custom.yaml", "authn"])
        .unwrap();
    assert_eq!(cli.config, PathBuf::from("custom.yaml"));
    assert_eq!(cli.env_file, Some(PathBuf::from("login.env")));
    assert!(matches!(cli.command, Command::Authn));
    let cli = Cli::try_parse_from(["authguard", "authz", "--env-file", "policy.env"]).unwrap();
    assert_eq!(cli.env_file, Some(PathBuf::from("policy.env")));
    assert!(Cli::try_parse_from(["authguard", "authn", "--bind", "127.0.0.1:8090"]).is_err());
    assert!(Cli::try_parse_from(["authguard", "authz", "--port", "8090"]).is_err());
    assert!(Cli::try_parse_from(["authguard", "console", "--endpoint", "http://localhost:8080"])
        .is_err());
    assert!(Cli::try_parse_from(["authguard", "console", "--token", "secret"]).is_err());
}
