//! Run with `AUTHGUARD__SDK__AUTHN__*` configured; no credentials or tokens are printed.
use authguard_sdk_rust::AuthguardAuthnClient;

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let client = AuthguardAuthnClient::from_env()?;
    let first = client.get_access_token().await?;
    if first != client.get_access_token().await? {
        return Err("Authguard cache check failed".into());
    }
    client.invalidate_access_token(Some(&first)).await;
    let next = client.get_access_token().await?;
    if first == next {
        return Err("Authguard refresh check failed".into());
    }
    client.invalidate_access_token(Some(&first)).await;
    if next != client.get_access_token().await? {
        return Err("Authguard conditional invalidation failed".into());
    }
    println!("AUTHGUARD_SDK_OK rust");
    Ok(())
}
