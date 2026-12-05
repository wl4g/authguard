use authguard_sdk_rust::sdk::authn::{
    workloadidentity::{WorkloadIdentityClient, WorkloadIdentityError, WorkloadIdentityOptions},
    AuthguardAuthnClient,
};
use std::io::{Read as _, Write as _};
use std::net::{TcpListener, TcpStream};
use std::sync::{
    atomic::{AtomicBool, AtomicUsize, Ordering},
    Arc, Mutex,
};
use std::time::Duration;

fn workload_identity(
    options: WorkloadIdentityOptions,
) -> Result<Arc<WorkloadIdentityClient>, WorkloadIdentityError> {
    let client = AuthguardAuthnClient::new(options)?;
    let identity = client.for_workload_identity();
    assert!(Arc::ptr_eq(&identity, &client.for_workload_identity()));
    Ok(identity)
}

struct AuthguardFixture {
    endpoint: String,
    count: Arc<AtomicUsize>,
    reply: Arc<Mutex<(u16, String, Duration)>>,
    requests: Arc<Mutex<Vec<String>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl AuthguardFixture {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}/auth/oidc/token", listener.local_addr().unwrap());
        let count = Arc::new(AtomicUsize::new(0));
        let reply = Arc::new(Mutex::new((
            200,
            r#"{"access_token":"token-1","token_type":"Bearer","expires_in":600}"#.to_string(),
            Duration::ZERO,
        )));
        let requests = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (thread_count, thread_reply, thread_requests, thread_stop) =
            (count.clone(), reply.clone(), requests.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            for stream in listener.incoming() {
                if thread_stop.load(Ordering::SeqCst) {
                    break;
                }
                let mut stream = stream.unwrap();
                stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                let mut bytes = Vec::new();
                let mut chunk = [0_u8; 4096];
                while let Ok(length) = stream.read(&mut chunk) {
                    if length == 0 {
                        break;
                    }
                    bytes.extend_from_slice(&chunk[..length]);
                    let text = String::from_utf8_lossy(&bytes);
                    if let Some((headers, body)) = text.split_once("\r\n\r\n") {
                        let length = headers
                            .lines()
                            .find_map(|line| {
                                line.to_lowercase()
                                    .strip_prefix("content-length: ")
                                    .map(str::to_string)
                            })
                            .and_then(|length| length.parse::<usize>().ok())
                            .unwrap_or(0);
                        if body.len() >= length {
                            break;
                        }
                    }
                }
                thread_requests.lock().unwrap().push(String::from_utf8_lossy(&bytes).to_string());
                thread_count.fetch_add(1, Ordering::SeqCst);
                let (status, body, delay) = thread_reply.lock().unwrap().clone();
                std::thread::sleep(delay);
                let _ = write!(stream, "HTTP/1.1 {status} Response\r\nContent-Type: application/json\r\nLocation: https://example.invalid/steal\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            }
        });
        Self { endpoint, count, reply, requests, stop, thread: Some(thread) }
    }
    fn options(&self) -> WorkloadIdentityOptions {
        WorkloadIdentityOptions {
            token_endpoint: self.endpoint.clone(),
            client_id: "workload:中".into(),
            key_id: "primary".into(),
            private_key_file: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../testdata/workload-key.pem"),
            allow_insecure_loopback: true,
            ..WorkloadIdentityOptions::default()
        }
    }
}

impl Drop for AuthguardFixture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(
            self.endpoint.trim_start_matches("http://").trim_end_matches("/auth/oidc/token"),
        );
        self.thread.take().unwrap().join().unwrap();
    }
}

#[test]
fn rejects_insecure_or_ambiguous_configuration() {
    for endpoint in [
        "http://example.com/auth/oidc/token",
        "https://user:secret@example.com/auth/oidc/token",
        "https://example.com/auth/oidc/token#fragment",
    ] {
        let options = WorkloadIdentityOptions {
            token_endpoint: endpoint.into(),
            client_id: "browser".into(),
            key_id: "primary".into(),
            private_key_file: std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../testdata/workload-key.pem"),
            allow_insecure_loopback: true,
            ..WorkloadIdentityOptions::default()
        };
        assert!(!format!("{options:?}").contains("secret@example"));
        assert!(workload_identity(options).is_err());
    }
    assert!(workload_identity(WorkloadIdentityOptions::new(
        "https://login.example/auth/oidc/token".into(),
        "browser".into(),
        String::new(),
        std::path::PathBuf::new()
    ))
    .is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn singleflight_encoding_and_conditional_invalidation() {
    let fixture = AuthguardFixture::new();
    let client = workload_identity(fixture.options()).unwrap();
    let mut tasks = Vec::new();
    for _ in 0..32 {
        let client = client.clone();
        tasks.push(tokio::spawn(async move { client.get_access_token().await.unwrap() }));
    }
    for task in tasks {
        assert_eq!(task.await.unwrap(), "token-1");
    }
    assert_eq!(fixture.count.load(Ordering::SeqCst), 1);
    {
        let requests = fixture.requests.lock().unwrap();
        assert!(!requests[0].to_lowercase().contains("authorization:"));
        assert!(requests[0].contains("client_assertion_type="));
        assert!(requests[0].contains("client_assertion="));
    }
    client.invalidate_access_token(Some("token-1")).await;
    fixture.reply.lock().unwrap().1 =
        r#"{"access_token":"token-2","token_type":"Bearer","expires_in":600}"#.into();
    assert_eq!(client.get_access_token().await.unwrap(), "token-2");
    client.invalidate_access_token(Some("token-1")).await;
    assert_eq!(client.get_access_token().await.unwrap(), "token-2");
    assert_eq!(fixture.count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn failed_refresh_never_serves_stale_and_coalesces_failures() {
    let fixture = AuthguardFixture::new();
    let mut options = fixture.options();
    options.max_cache_ttl = Duration::from_millis(1000);
    let client = workload_identity(options).unwrap();
    client.get_access_token().await.unwrap();
    tokio::time::sleep(Duration::from_millis(1100)).await;
    *fixture.reply.lock().unwrap() = (
        401,
        r#"{"error":"invalid_client","error_description":"secret:+ 中 token-1"}"#.into(),
        Duration::ZERO,
    );
    for _ in 0..8 {
        let error = client.get_access_token().await.unwrap_err().to_string();
        assert!(error.contains("invalid_client"));
        assert!(!error.contains("secret:"));
    }
    assert_eq!(fixture.count.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn rotating_file_is_read_on_refresh_and_missing_file_fails_closed() {
    let fixture = AuthguardFixture::new();
    let file = std::env::temp_dir().join(format!(
        "authguard-sdk-secret-{}-{}",
        std::process::id(),
        fixture.endpoint.split(':').nth(2).unwrap().replace('/', "_")
    ));
    let key = include_bytes!("../../../testdata/workload-key.pem");
    std::fs::write(&file, key).unwrap();
    let mut options = fixture.options();
    options.private_key_file = file.clone();
    let client = workload_identity(options).unwrap();
    client.get_access_token().await.unwrap();
    std::fs::write(&file, "invalid private key").unwrap();
    client.invalidate_access_token(None).await;
    assert!(client.get_access_token().await.is_err());
    assert_eq!(fixture.count.load(Ordering::SeqCst), 1);
    std::fs::write(&file, key).unwrap();
    client.invalidate_access_token(None).await;
    client.get_access_token().await.unwrap();
    std::fs::remove_file(file).unwrap();
    client.invalidate_access_token(None).await;
    assert!(client.get_access_token().await.is_err());
}

#[tokio::test]
async fn rejects_malformed_redirect_and_slow_responses() {
    let fixture = AuthguardFixture::new();
    for body in [
        "null",
        "[]",
        "{}",
        r#"{"access_token":"x","token_type":"Bearer","expires_in":true}"#,
        r#"{"access_token":"x","token_type":"Bearer","expires_in":0}"#,
        r#"{"access_token":"x\nsecret","token_type":"Bearer","expires_in":600}"#,
    ] {
        fixture.reply.lock().unwrap().1 = body.into();
        assert!(workload_identity(fixture.options()).unwrap().get_access_token().await.is_err());
    }
    fixture.reply.lock().unwrap().0 = 302;
    assert!(workload_identity(fixture.options()).unwrap().get_access_token().await.is_err());
    fixture.reply.lock().unwrap().2 = Duration::from_millis(80);
    let mut options = fixture.options();
    options.timeout = Duration::from_millis(15);
    assert!(workload_identity(options).unwrap().get_access_token().await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "invoked by the platform E2E runner"]
async fn test_authguard_authn_client_example() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(std::env::var("AUTHGUARD_E2E_SDK_EXAMPLE").as_deref(), Ok("true"));
    let authn_client = AuthguardAuthnClient::from_env()?;
    let client = authn_client.for_workload_identity();
    assert!(Arc::ptr_eq(&client, &authn_client.for_workload_identity()));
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
