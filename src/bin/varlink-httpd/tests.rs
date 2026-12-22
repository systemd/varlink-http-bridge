// SPDX-License-Identifier: LGPL-2.1-or-later

use super::*;
use futures_util::{SinkExt, StreamExt};
use reqwest::Client;
use std::os::fd::OwnedFd;
use tokio::task::JoinSet;
use tokio_tungstenite::tungstenite::Message as WsMsg;

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;
use varlink_http_bridge::TlsChannelBinding;
use varlink_http_bridge::sysconf::CredentialsLoader;

/// A credentials directory for a test, from a `TempDir` or a path.
fn creds(dir: impl AsRef<std::path::Path>) -> CredentialsLoader {
    CredentialsLoader::from_dir(dir.as_ref())
}

/// Saves each test from assembling an `AuthRequest` and its backing `HeaderMap`.
fn check_request(
    auth: &dyn Authenticator,
    method: &str,
    path: &str,
    auth_header: Option<&str>,
    nonce: Option<&str>,
    tls_channel_binding: Option<&TlsChannelBinding>,
) -> anyhow::Result<()> {
    let mut headers = axum::http::HeaderMap::new();
    if let Some(v) = auth_header {
        headers.insert("authorization", v.parse().unwrap());
    }
    if let Some(v) = nonce {
        // literal SSHAUTH_NONCE_HEADER, which is compiled out without "sshauth"
        headers.insert("x-auth-nonce", v.parse().unwrap());
    }
    auth.check_request(&AuthRequest {
        method,
        path,
        headers: &headers,
        tls_channel_binding,
    })
}

/// Bundles a spawned test server task with its bound address.
/// Dropping aborts the task, so each test's server is cleaned up
/// at end of scope.
struct TestServer<A> {
    handle: tokio::task::JoinHandle<()>,
    addr: A,
}

impl<A> Drop for TestServer<A> {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// A simple log capture for tests.  Installed once (via `init_test_logger`)
/// and accumulates all `info!` and above messages so tests can assert on them.
struct TestLogger;

static TEST_LOG_MESSAGES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

impl log::Log for TestLogger {
    fn enabled(&self, _: &log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &log::Record) {
        TEST_LOG_MESSAGES
            .lock()
            .unwrap()
            .push(format!("[{}] {}", record.level(), record.args()));
    }

    fn flush(&self) {}
}

/// Returns if exactly `message` was logged, like `"[WARN] some text"`.
fn logged(message: &str) -> bool {
    TEST_LOG_MESSAGES
        .lock()
        .unwrap()
        .iter()
        .any(|m| m == message)
}

fn init_test_logger() {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        log::set_logger(&TestLogger).unwrap();
        log::set_max_level(log::LevelFilter::Trace);
    });
}

/// Build (if needed) and return the path to the varlinkctl-helper binary.
fn helper_binary() -> std::path::PathBuf {
    static HELPER: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();

    HELPER
        .get_or_init(|| {
            // Ask cargo where it put the binary, the layout of the target
            // directory is not stable so it cannot be derived from the
            // path of the test executable.
            let output = std::process::Command::new(env!("CARGO"))
                .args(["build", "--bin", "varlinkctl-http", "--message-format=json"])
                .stderr(std::process::Stdio::inherit())
                .output()
                .expect("failed to run cargo build");
            assert!(
                output.status.success(),
                "cargo build --bin varlinkctl-http failed"
            );

            std::str::from_utf8(&output.stdout)
                .expect("cargo build output is not valid UTF-8")
                .lines()
                .filter_map(|line| serde_json::from_str::<Value>(line).ok())
                .find(|msg| {
                    msg["reason"] == "compiler-artifact"
                        && msg["target"]["name"] == "varlinkctl-http"
                        && msg["executable"].is_string()
                })
                .and_then(|msg| msg["executable"].as_str().map(std::path::PathBuf::from))
                .expect("cargo build did not report the varlinkctl-http executable")
        })
        .clone()
}

/// Run `varlinkctl call <method> <params>` against `bridge_url`,
/// returning the process output. `extra_env` adds environment
/// variables (e.g. `XDG_CONFIG_HOME`, `VARLINK_SSH_KEY`).
async fn run_varlinkctl_call(
    bridge_url: &str,
    method: &str,
    params: &str,
    more: bool,
    extra_env: &[(&str, &std::path::Path)],
) -> std::process::Output {
    let exec = format!("exec:{}", helper_binary().display());
    let mut args = vec!["call"];
    if more {
        args.push("--more");
    }
    args.extend(["--json=short", exec.as_str(), method, params]);

    let mut cmd = tokio::process::Command::new("varlinkctl");
    cmd.args(&args)
        .env("VARLINK_BRIDGE_URL", bridge_url)
        // remove to avoid external env contamination
        .env_remove("SSH_AUTH_SOCK");
    for (key, val) in extra_env {
        cmd.env(key, val);
    }
    cmd.output().await.expect("failed to run varlinkctl")
}

/// Assert a `varlinkctl` call succeeded and returned this hosts hostname.
fn assert_describe_reply(output: &std::process::Output) {
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        output.status.success(),
        "varlinkctl failed (stderr: {stderr})"
    );

    let stdout = std::str::from_utf8(&output.stdout).unwrap();
    let line = stdout.trim_start_matches('\x1e');
    let body: Value = serde_json::from_str(line).expect("varlinkctl output not valid JSON");
    assert_eq!(body["KernelRelease"], expected_kernel_release());
}

fn expected_kernel_release() -> String {
    std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .expect("failed to read kernel release")
        .trim()
        .to_string()
}

/// Returns the address of the service `name`, without a provider.
fn service(name: &str) -> ServiceAddress {
    ServiceAddress::parse(name, &HashMap::new()).expect("valid service name was refused")
}

/// Returns the status and the JSON body of a GET for `path`.
async fn get_json(client: &Client, addr: std::net::SocketAddr, path: &str) -> (StatusCode, Value) {
    let res = client
        .get(format!("http://{addr}/{path}"))
        .send()
        .await
        .expect("failed to get from test server");
    let status = res.status();
    let body: Value = res.json().await.expect("body invalid");
    (status, body)
}

#[test]
fn test_service_name_parse() {
    for name in ["io.systemd.Hostname", "a.b", "org.example-2.x9"] {
        let service = ServiceName::parse(name).expect("valid name was refused");
        assert_eq!(service.as_str(), name);
        assert_eq!(service.to_string(), name);
    }

    for name in [
        "",
        "nodots",
        "9io.systemd",
        "io..systemd",
        "io.systemd.",
        "-io.systemd",
        "io.systemd-",
        "io.sys_temd",
        "../io.systemd.Hostname",
        "dir/io.systemd.Hostname",
        "io.systemd.Hostname\nx",
    ] {
        let err = ServiceName::parse(name).expect_err("invalid name was accepted");
        assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name}");
    }
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_names_the_service_when_the_interface_is_invalid_too() {
    let server = run_test_server("/run/systemd").await;

    let path = "idl/not_valid/also_not_valid";
    let (status, body) = get_json(&Client::new(), server.addr, path).await;

    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(
        body["error"],
        "invalid socket name (must be a valid varlink interface name): not_valid"
    );
}

fn varlink_sockets_at(path: &str) -> VarlinkSockets {
    VarlinkSockets::from_path(path).expect("varlink sockets")
}

async fn run_test_server(varlink_sockets_path: &str) -> TestServer<std::net::SocketAddr> {
    run_test_server_with_auth(
        varlink_sockets_path,
        vec![Box::new(crate::AllowAllAuthenticator { reason: "test" })],
    )
    .await
}

async fn run_test_server_with_auth(
    varlink_sockets_path: &str,
    authenticators: Vec<Box<dyn Authenticator>>,
) -> TestServer<std::net::SocketAddr> {
    run_test_server_with_timeout(varlink_sockets_path, authenticators, HEADER_READ_TIMEOUT).await
}

async fn run_test_server_with_timeout(
    varlink_sockets_path: &str,
    authenticators: Vec<Box<dyn Authenticator>>,
    header_read_timeout: Duration,
) -> TestServer<std::net::SocketAddr> {
    // the logger is process-global and installed once, so leaving it to
    // individual tests makes debug output depend on execution order
    init_test_logger();

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind to random port failed");
    let addr = listener
        .local_addr()
        .expect("failed to extract local address");

    let varlink_sockets_path = varlink_sockets_path.to_string();
    let handle = tokio::spawn(async move {
        start_server(
            Transport::Tcp(listener),
            None,
            varlink_sockets_at(&varlink_sockets_path),
            authenticators,
            header_read_timeout,
        )
        .await
        .expect("server failed");
    });

    TestServer { handle, addr }
}

/// GET the generated `OpenAPI` document for `socket`/`interface`.
async fn fetch_openapi(addr: std::net::SocketAddr, socket: &str, interface: &str) -> Value {
    let res = Client::new()
        .get(format!("http://{addr}/openapi/{socket}/{interface}"))
        .send()
        .await
        .unwrap_or_else(|e| panic!("failed to get openapi for {socket}/{interface}: {e}"));
    assert_eq!(res.status(), 200, "GET openapi for {socket}/{interface}");
    res.json()
        .await
        .unwrap_or_else(|e| panic!("invalid openapi json for {socket}/{interface}: {e}"))
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_hostname_post() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert!(body["Hostname"].as_str().is_some_and(|h| !h.is_empty()));
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_service_get() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .get(format!(
            "http://{}/services/io.systemd.Hostname",
            server.addr,
        ))
        .send()
        .await
        .expect("failed to get from test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert_eq!(body["product"], "systemd (systemd-hostnamed)");
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_services_get() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .get(format!("http://{}/services", server.addr))
        .send()
        .await
        .expect("failed to get from test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert!(
        body["services"]
            .as_array()
            .expect("sockets not an array")
            .contains(&json!({"name": "io.systemd.Hostname"}))
    );
}

/// The links are followed so they cannot drift from the routes that serve them.
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_service_interface_get() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .get(format!(
            "http://{}/services/io.systemd.Hostname/io.systemd.Hostname",
            server.addr,
        ))
        .send()
        .await
        .expect("failed to get from test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");

    for key in ["methods", "types", "errors"] {
        assert!(
            body.get(key).is_some_and(Value::is_array),
            "{key} must be an array: {body}"
        );
    }
    // the full list grows with systemd releases, Describe has always been there
    assert!(
        body["methods"]
            .as_array()
            .is_some_and(|methods| methods.iter().any(|m| m["name"] == json!("Describe"))),
        "unexpected methods: {body}"
    );

    for (key, expected) in [
        ("idl", "/idl/io.systemd.Hostname/io.systemd.Hostname"),
        (
            "openapi",
            "/openapi/io.systemd.Hostname/io.systemd.Hostname",
        ),
    ] {
        let link = body[key].as_str().expect("link must be a string");
        assert_eq!(link, expected);
        let res = client
            .get(format!("http://{}{link}", server.addr))
            .send()
            .await
            .unwrap_or_else(|e| panic!("failed to follow the {key} link: {e}"));
        assert_eq!(res.status(), 200, "the {key} link must be routable");
        let text = res.text().await.expect("link body is not text");
        assert!(
            text.contains("io.systemd.Hostname"),
            "the linked {key} must describe the interface: {text}"
        );
    }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_hostname_parallel() {
    const NUM_TASKS: u32 = 10;

    let server = run_test_server("/run/systemd").await;
    let url = format!("http://{}/call/io.systemd.Hostname.Describe", server.addr);

    let mut set = JoinSet::new();
    let client = Client::new();
    for _ in 0..NUM_TASKS {
        let client = client.clone();
        let target_url = url.clone();

        set.spawn(async move {
            let res = client
                .post(target_url)
                .json(&json!({}))
                .send()
                .await
                .expect("failed to post to test server");

            assert_eq!(res.status(), 200);
            let body: Value = res.json().await.expect("varlink body invalid");

            body["KernelRelease"]
                .as_str()
                .unwrap_or_default()
                .to_string()
        });
    }
    let expected = expected_kernel_release();

    let mut count = 0;
    while let Some(res) = set.join_next().await {
        let kernel_release = res.expect("client task to collect results panicked");
        assert_eq!(expected, kernel_release);
        count += 1;
    }
    assert_eq!(count, NUM_TASKS);
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_service_query_param() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/org.varlink.service.GetInfo?service=io.systemd.Hostname",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert_eq!(body["product"], "systemd (systemd-hostnamed)");
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_bad_request_on_malformed_json() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            "http://{}/call/org.varlink.service.GetInfo",
            server.addr,
        ))
        .body("this is NOT valid json")
        .header("Content-Type", "application/json")
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

// the spec asks bridges to accept an empty request body as `{}`
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_call_accepts_empty_body() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe",
            server.addr,
        ))
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert_eq!(body["KernelRelease"], expected_kernel_release());
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_unknown_varlink_address() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            "http://{}/call/no.such.address.SomeMethod",
            server.addr,
        ))
        .body("{}")
        .header("Content-Type", "application/json")
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let body: Value = res.json().await.expect("error body invalid");
    let error_msg = body["error"].as_str().expect("error field missing");
    assert!(
        error_msg.starts_with("I/O error:"),
        "expected I/O error message, got: {error_msg}"
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_error_404_for_missing_method() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            "http://{}/call/com.missing.Call?service=io.systemd.Hostname",
            server.addr
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");

    assert_eq!(res.status(), StatusCode::NOT_FOUND);
    let body: Value = res.json().await.expect("error body invalid");
    assert_eq!(body["error"], "Method not found: com.missing.Call");
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_bad_request_for_unclean_address() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            // %2f is url encoding for "/" so socket param is ../io.systemd.Hostname
            "http://{}/call/com.missing.Call?service=..%2fio.systemd.Hostname",
            server.addr
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("error body invalid");
    assert_eq!(
        body["error"],
        "invalid socket name (must be a valid varlink interface name): ../io.systemd.Hostname"
    );
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_bad_request_for_invalid_chars_in_address() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!(
            // %0A is \n
            "http://{}/call/com.missing.Call?service=io.systemd.Hostname%0Abad-msg",
            server.addr
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("error body invalid");
    assert_eq!(
        body["error"],
        "invalid socket name (must be a valid varlink interface name): io.systemd.Hostname\nbad-msg"
    );
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_error_bad_request_for_method_without_dots() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    let res = client
        .post(format!("http://{}/call/NoDots", server.addr))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");

    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    let body: Value = res.json().await.expect("error body invalid");
    assert_eq!(
        body["error"],
        "cannot derive service from method 'NoDots': no dots in name"
    );
}

#[test_with::path(/run/systemd)]
#[tokio::test]
async fn test_health_endpoint() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .get(format!("http://{}/health", server.addr))
        .send()
        .await
        .expect("failed to get health endpoint");

    assert_eq!(res.status(), 200);
}

#[test]
fn test_varlink_sockets_dir_or_file_missing() {
    let Err(err) = VarlinkSockets::from_path("/does-not-exist") else {
        panic!("a missing path must be refused");
    };
    assert!(
        err.to_string().contains("failed to stat /does-not-exist"),
        "{err}"
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_single_socket_post() {
    let server = run_test_server("/run/systemd/io.systemd.Hostname").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert!(body["Hostname"].as_str().is_some_and(|h| !h.is_empty()));
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_single_socket_rejects_wrong_name() {
    let server = run_test_server("/run/systemd/io.systemd.Hostname").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Wrong.Describe",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), StatusCode::BAD_GATEWAY);
    let body: Value = res.json().await.expect("error body invalid");
    assert_eq!(
        body["error"],
        "socket 'io.systemd.Wrong' not available (only 'io.systemd.Hostname' is available)"
    );
}

/// Returns a directory to serve in which `io.systemd.Hostname` has the
/// providers `foo` and `bar-1`, and `io.example.Plain` has none.
fn sockets_with_providers() -> tempfile::TempDir {
    let hostnamed = "/run/systemd/io.systemd.Hostname";
    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let providers = tmpdir.path().join("io.systemd.Hostname");
    std::fs::create_dir(&providers).expect("failed to create directory");
    for link in [
        providers.join("foo"),
        providers.join("bar-1"),
        providers.join("-invalid"),
        tmpdir.path().join("io.example.Plain"),
    ] {
        std::os::unix::fs::symlink(hostnamed, link).expect("failed to create symlink");
    }
    std::fs::write(providers.join("no-socket"), "").expect("failed to create file");
    tmpdir
}

async fn run_test_server_in(dir: &tempfile::TempDir) -> TestServer<std::net::SocketAddr> {
    run_test_server(dir.path().to_str().expect("tempdir path not utf8")).await
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_provider_call() {
    let dir = sockets_with_providers();
    let server = run_test_server_in(&dir).await;

    for url in [
        "call/io.systemd.Hostname.Describe?provider=foo",
        "call/io.systemd.Hostname/io.systemd.Hostname.Describe?provider=bar-1",
        "call/org.varlink.service.GetInfo?service=io.systemd.Hostname&provider=foo",
        "call/io.systemd.Hostname.Describe?service=io.example.Plain",
    ] {
        let res = Client::new()
            .post(format!("http://{}/{url}", server.addr))
            .json(&json!({}))
            .send()
            .await
            .expect("failed to post to test server");
        assert_eq!(res.status(), 200, "{url}");
    }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_provider_call_errors() {
    let dir = sockets_with_providers();
    let server = run_test_server_in(&dir).await;

    for (url, status, error) in [
        (
            "call/io.systemd.Hostname.Describe",
            StatusCode::BAD_REQUEST,
            "has several providers",
        ),
        (
            "call/io.systemd.Hostname.Describe?service=io.example.Plain&provider=foo",
            StatusCode::BAD_REQUEST,
            "has no providers",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=",
            StatusCode::BAD_REQUEST,
            "invalid provider name",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=..",
            StatusCode::BAD_REQUEST,
            "invalid provider name",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=a%2Fb",
            StatusCode::BAD_REQUEST,
            "invalid provider name",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=-invalid",
            StatusCode::BAD_REQUEST,
            "invalid provider name",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=missing",
            StatusCode::NOT_FOUND,
            "has no provider 'missing'",
        ),
        (
            "call/io.systemd.Hostname.Describe?provider=no-socket",
            StatusCode::NOT_FOUND,
            "has no provider 'no-socket'",
        ),
    ] {
        let res = Client::new()
            .post(format!("http://{}/{url}", server.addr))
            .json(&json!({}))
            .send()
            .await
            .expect("failed to post to test server");
        assert_eq!(res.status(), status, "{url}");
        let body: Value = res.json().await.expect("error body invalid");
        let message = body["error"].as_str().expect("no error message");
        assert!(message.contains(error), "{url}: {message}");
    }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_provider_services_get() {
    let dir = sockets_with_providers();
    let server = run_test_server_in(&dir).await;
    let client = Client::new();
    let get = async |path: &str| get_json(&client, server.addr, path).await;

    let (status, body) = get("services").await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"services": [
            {"name": "io.example.Plain"},
            {"name": "io.systemd.Hostname", "providers": ["bar-1", "foo"]},
        ]})
    );
    let warning = "[WARN] ignoring socket \"-invalid\" of service 'io.systemd.Hostname': \
                   not a valid provider name";
    assert!(
        logged(warning),
        "a socket with an invalid provider name must be logged"
    );

    let (status, body) = get("services/io.systemd.Hostname?provider=foo").await;
    assert_eq!(status, 200);
    assert_eq!(body["product"], "systemd (systemd-hostnamed)");

    let (status, body) = get("services/io.example.Plain").await;
    assert_eq!(status, 200);
    assert_eq!(body["product"], "systemd (systemd-hostnamed)");

    for path in [
        "services/io.systemd.Hostname",
        "services/io.systemd.Hostname/io.systemd.Hostname",
        "idl/io.systemd.Hostname/io.systemd.Hostname",
        "openapi/io.systemd.Hostname/io.systemd.Hostname",
        "services/io.example.Plain?provider=foo",
    ] {
        let (status, _) = get(path).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path}");
    }

    let (status, body) = get("services/io.systemd.Hostname/io.systemd.Hostname?provider=foo").await;
    assert_eq!(status, 200);
    assert_eq!(
        body["idl"],
        "/idl/io.systemd.Hostname/io.systemd.Hostname?provider=foo"
    );
    assert_eq!(
        body["openapi"],
        "/openapi/io.systemd.Hostname/io.systemd.Hostname?provider=foo"
    );

    let (status, body) = get("openapi/io.systemd.Hostname/io.systemd.Hostname?provider=foo").await;
    assert_eq!(status, 200);
    let operation =
        &body["paths"]["/call/io.systemd.Hostname/io.systemd.Hostname.Describe"]["post"];
    let reference = json!({"$ref": "#/components/parameters/provider"});
    assert!(
        operation["parameters"]
            .as_array()
            .expect("no parameters")
            .contains(&reference)
    );
    let provider = &body["components"]["parameters"]["provider"];
    assert_eq!(provider["name"], "provider");
    assert_eq!(provider["required"], true);
    assert_eq!(provider["example"], "foo");

    let res = client
        .get(format!(
            "http://{}/idl/io.systemd.Hostname/io.systemd.Hostname?provider=foo",
            server.addr
        ))
        .send()
        .await
        .expect("failed to get from test server");
    assert_eq!(res.status(), 200);
    let idl = res.text().await.expect("idl body invalid");
    assert!(idl.contains("interface io.systemd.Hostname"), "{idl}");

    std::fs::create_dir(dir.path().join("io.example.Empty")).expect("failed to create directory");
    let (status, body) = get("services").await;
    assert_eq!(status, 200);
    assert_eq!(
        body["services"][0],
        json!({"name": "io.example.Empty", "providers": []})
    );
}

#[tokio::test]
async fn test_provider_directory_that_cannot_be_listed_is_no_service() {
    use std::os::unix::fs::PermissionsExt;

    // root can list any directory
    if rustix::process::geteuid().is_root() {
        return;
    }
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let unreadable = dir.path().join("io.example.Unreadable");
    std::fs::create_dir(&unreadable).expect("failed to create directory");
    let set_mode = |mode| {
        std::fs::set_permissions(&unreadable, std::fs::Permissions::from_mode(mode))
            .expect("failed to set permissions");
    };
    let server = run_test_server_in(&dir).await;

    set_mode(0o000);
    let (status, body) = get_json(&Client::new(), server.addr, "services").await;
    // so that the tempdir can be removed
    set_mode(0o700);
    assert_eq!(status, 200);
    assert_eq!(body, json!({"services": []}));
    let warning = "[WARN] not listing service 'io.example.Unreadable': \
                   cannot list its providers: Permission denied (os error 13)";
    assert!(
        logged(warning),
        "a directory that cannot be listed must be logged"
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[test_with::path(/run/systemd/io.systemd.Manager)]
#[tokio::test]
async fn test_provider_connections_are_not_mixed_up() {
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    let providers = dir.path().join("io.example.Service");
    std::fs::create_dir(&providers).expect("failed to create directory");
    for (provider, socket) in [
        ("a", "/run/systemd/io.systemd.Hostname"),
        ("b", "/run/systemd/io.systemd.Manager"),
    ] {
        std::os::unix::fs::symlink(socket, providers.join(provider))
            .expect("failed to create symlink");
    }
    let server = run_test_server_in(&dir).await;

    // one client, so that the calls share a connection and with it the cache
    let client = Client::new();
    let mut interfaces = Vec::new();
    for provider in ["a", "b", "a"] {
        let path = format!("services/io.example.Service?provider={provider}");
        let (status, body) = get_json(&client, server.addr, &path).await;
        assert_eq!(status, 200, "{provider}");
        interfaces.push(body["interfaces"].clone());
    }
    assert!(interfaces[0].to_string().contains("io.systemd.Hostname"));
    assert!(interfaces[1].to_string().contains("io.systemd.Manager"));
    assert_eq!(interfaces[0], interfaces[2]);
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_provider_ws() {
    let dir = sockets_with_providers();
    let server = run_test_server_in(&dir).await;

    for prefix in ["services", "sockets"] {
        let url = format!(
            "ws://{}/ws/{prefix}/io.systemd.Hostname?provider=foo",
            server.addr
        );
        tokio_tungstenite::connect_async(&url)
            .await
            .expect("WS connect failed");
    }

    let url = format!("ws://{}/ws/services/io.systemd.Hostname", server.addr);
    match tokio_tungstenite::connect_async(&url).await {
        Err(tokio_tungstenite::tungstenite::Error::Http(res)) => {
            assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        }
        other => panic!("expected an HTTP error, got {other:?}"),
    }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_provider_directory_may_be_a_symlink() {
    let providers = tempfile::tempdir().expect("failed to create tempdir");
    std::os::unix::fs::symlink(
        "/run/systemd/io.systemd.Hostname",
        providers.path().join("foo"),
    )
    .expect("failed to create symlink");
    let dir = tempfile::tempdir().expect("failed to create tempdir");
    std::os::unix::fs::symlink(providers.path(), dir.path().join("io.systemd.Hostname"))
        .expect("failed to create symlink");
    let server = run_test_server_in(&dir).await;

    let (_, body) = get_json(&Client::new(), server.addr, "services").await;
    assert_eq!(
        body,
        json!({"services": [{"name": "io.systemd.Hostname", "providers": ["foo"]}]})
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_single_socket_has_no_providers() {
    let server = run_test_server("/run/systemd/io.systemd.Hostname").await;

    let res = Client::new()
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe?provider=foo",
            server.addr
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
}

#[test]
fn test_provider_name_parse() {
    for name in ["foo", "machine-123", "1vm", "a--b", "_a", "foo.bar", "tpm2"] {
        assert_eq!(
            ProviderName::parse(name)
                .expect("valid name was refused")
                .to_string(),
            name
        );
    }
    let too_long = "a".repeat(256);
    for name in [
        "", ".", "..", ".hidden", "-a", "a/b", "/a", "a b", "a\n", "ä", &too_long,
    ] {
        let err = ProviderName::parse(name).expect_err("invalid name was accepted");
        assert_eq!(err.status, StatusCode::BAD_REQUEST, "{name}");
    }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlink_unix_sockets_in_follows_symlinks() {
    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let symlink_path = tmpdir.path().join("io.systemd.Hostname");

    std::os::unix::fs::symlink("/run/systemd/io.systemd.Hostname", &symlink_path)
        .expect("failed to create symlink");

    let dir_fd = OwnedFd::from(std::fs::File::open(tmpdir.path()).unwrap());
    let vs = VarlinkSockets::SocketDir { dirfd: dir_fd };
    let sockets = vs.list_sockets().await.expect("list_sockets failed");
    let names: Vec<&str> = sockets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["io.systemd.Hostname"]);
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlink_unix_sockets_in_skips_dangling_symlinks() {
    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");

    let good = tmpdir.path().join("io.systemd.Hostname");
    std::os::unix::fs::symlink("/run/systemd/io.systemd.Hostname", &good)
        .expect("failed to create symlink");

    let bad = tmpdir.path().join("io.example.Bad");
    std::os::unix::fs::symlink("/no/such/socket", &bad).expect("failed to create dangling symlink");

    let dir_fd = OwnedFd::from(std::fs::File::open(tmpdir.path()).unwrap());
    let vs = VarlinkSockets::SocketDir { dirfd: dir_fd };
    let sockets = vs
        .list_sockets()
        .await
        .expect("list_sockets should not fail on dangling symlinks");
    let names: Vec<&str> = sockets.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(names, ["io.systemd.Hostname"]);
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_idl_get() {
    let server = run_test_server("/run/systemd").await;

    let res = Client::new()
        .get(format!(
            "http://{}/idl/io.systemd.Hostname/io.systemd.Hostname",
            server.addr,
        ))
        .send()
        .await
        .expect("failed to get idl");
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("text/plain; charset=utf-8"),
    );

    let body = res.text().await.expect("idl body is not text");
    assert!(
        body.contains("interface io.systemd.Hostname"),
        "the IDL must name the interface it describes: {body}"
    );
    assert!(
        body.contains("method Describe"),
        "the IDL must carry the methods: {body}"
    );
}

/// The IDL is handed back unparsed, so it must stay parsable by the same
/// code `/openapi/` uses; otherwise the two endpoints describe different
/// things for the same interface.
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_idl_matches_openapi_title() {
    let server = run_test_server("/run/systemd").await;

    let body = Client::new()
        .get(format!(
            "http://{}/idl/io.systemd.Hostname/io.systemd.Hostname",
            server.addr,
        ))
        .send()
        .await
        .expect("failed to get idl")
        .text()
        .await
        .expect("idl body is not text");
    let iface: zlink::idl::Interface<'_> = body.as_str().try_into().expect("unparsable IDL");

    let doc = fetch_openapi(server.addr, "io.systemd.Hostname", "io.systemd.Hostname").await;
    assert_eq!(doc["info"]["title"], iface.name().as_str());
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_real_systemd_openapi_get() {
    let server = run_test_server("/run/systemd").await;

    let body = fetch_openapi(server.addr, "io.systemd.Hostname", "io.systemd.Hostname").await;
    assert_eq!(body["openapi"], "3.1.0");
    assert!(body.get("paths").is_some(), "missing 'paths' key");
    assert!(body.get("info").is_some(), "missing 'info' key");
    assert_eq!(body["info"]["title"], "io.systemd.Hostname");
}

// Guards against the generated document and the router drifting apart:
// every documented path must be served, and calling a documented method
// must work end to end.
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_openapi_paths_are_routable() {
    let server = run_test_server("/run/systemd").await;

    let client = Client::new();
    let doc = fetch_openapi(server.addr, "io.systemd.Hostname", "io.systemd.Hostname").await;

    let paths = doc["paths"].as_object().expect("missing 'paths' object");
    for path in paths.keys() {
        // GET, never POST: the paths include the real hostnamed's Set*
        // methods, and an empty body unsets the host's static hostname.
        let res = client
            .get(format!("http://{}{path}", server.addr))
            .send()
            .await
            .expect("failed to get documented path");
        assert_eq!(
            res.status(),
            405,
            "documented path '{path}' is not routed as a call path"
        );
    }

    let describe_path = "/call/io.systemd.Hostname/io.systemd.Hostname.Describe";
    assert!(
        paths.contains_key(describe_path),
        "expected '{describe_path}' in generated paths"
    );
    let res = client
        .post(format!("http://{}{describe_path}", server.addr))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to documented Describe path");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("varlink body invalid");
    assert!(body["Hostname"].as_str().is_some_and(|h| !h.is_empty()));
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_ws_hostname_describe() {
    let server = run_test_server("/run/systemd").await;
    let url = format!("ws://{}/ws/services/io.systemd.Hostname", server.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");

    let mut msg = r#"{"method":"io.systemd.Hostname.Describe","parameters":{}}"#.to_string();
    msg.push('\0');
    ws.send(WsMsg::Text(msg.into()))
        .await
        .expect("WS send failed");

    // each varlink message arrives as one WS binary frame (with NUL delimiter)
    let msg = ws
        .next()
        .await
        .expect("no WS response")
        .expect("WS recv error");
    let data = msg.into_data();
    let json_bytes = data.strip_suffix(&[0]).unwrap_or(&data);
    let body: Value = serde_json::from_slice(json_bytes).expect("response not valid JSON");

    // raw varlink protocol wraps responses in "parameters"
    assert_eq!(
        body["parameters"]["KernelRelease"],
        expected_kernel_release()
    );
}

/// A stub varlink socket, so that the close handshake tests do not
/// depend on a real varlink service being around. With `keep_open` the
/// accepted connections are held so the bridge does not see EOF.
struct StubVarlinkSocket {
    _tmpdir: tempfile::TempDir,
    path: std::path::PathBuf,
    handle: tokio::task::JoinHandle<()>,
}

impl Drop for StubVarlinkSocket {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

fn run_stub_varlink_socket(keep_open: bool) -> StubVarlinkSocket {
    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let path = tmpdir.path().join("io.test.Stub");
    let listener = tokio::net::UnixListener::bind(&path).expect("failed to bind stub socket");

    let handle = tokio::spawn(async move {
        let mut conns = Vec::new();
        while let Ok((conn, _)) = listener.accept().await {
            if keep_open {
                conns.push(conn);
            }
        }
    });

    StubVarlinkSocket {
        _tmpdir: tmpdir,
        path,
        handle,
    }
}

async fn connect_stub_ws(stub: &StubVarlinkSocket) -> (TestServer<std::net::SocketAddr>, WsStream) {
    let server = run_test_server(stub.path.to_str().expect("stub path not utf8")).await;
    let url = format!("ws://{}/ws/services/io.test.Stub", server.addr);
    let (ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");
    (server, ws)
}

/// The stream must end cleanly, i.e. tungstenite must not report
/// `ResetWithoutClosingHandshake` because the peer just went away.
async fn assert_ws_closed_cleanly(ws: &mut WsStream) {
    let msg = ws
        .next()
        .await
        .expect("no close frame, connection just went away")
        .expect("WS recv error instead of a close frame");
    assert!(
        matches!(msg, WsMsg::Close(_)),
        "expected close, got {msg:?}"
    );
    assert!(ws.next().await.is_none(), "expected end of stream");
}

/// Asserts that the bridge ends the connection when it is sent `msgs`.
async fn assert_ws_ended_by(msgs: Vec<WsMsg>) {
    let stub = run_stub_varlink_socket(true);
    let (_server, mut ws) = connect_stub_ws(&stub).await;
    for msg in msgs {
        // the bridge may be gone before the send is through
        let _ = ws.send(msg).await;
    }
    let outcome = tokio::time::timeout(Duration::from_secs(30), ws.next())
        .await
        .expect("the connection must end");
    assert!(matches!(outcome, Some(Err(_))), "connection still open");
}

#[tokio::test]
async fn test_ws_message_over_the_limit_ends_the_connection() {
    assert_ws_ended_by(vec![WsMsg::Binary(vec![0; MAX_CLIENT_REQUEST + 1].into())]).await;
}

/// Checks that the limit holds for a message split into frames that are
/// each under it.
#[tokio::test]
async fn test_ws_fragmented_message_over_the_limit_ends_the_connection() {
    use tokio_tungstenite::tungstenite::protocol::frame::Frame;
    use tokio_tungstenite::tungstenite::protocol::frame::coding::{Data, OpCode};

    let half = vec![0; MAX_CLIENT_REQUEST / 2 + 1];
    assert_ws_ended_by(vec![
        WsMsg::Frame(Frame::message(
            half.clone(),
            OpCode::Data(Data::Binary),
            false,
        )),
        WsMsg::Frame(Frame::message(half, OpCode::Data(Data::Continue), true)),
    ])
    .await;
}

/// The header read timeout of [`run_impatient_test_server`].
const SHORT_HEADER_READ_TIMEOUT: Duration = Duration::from_millis(500);

/// Starts a server with [`SHORT_HEADER_READ_TIMEOUT`].
async fn run_impatient_test_server(stub: &StubVarlinkSocket) -> TestServer<std::net::SocketAddr> {
    run_test_server_with_timeout(
        stub.path.to_str().expect("stub path not utf8"),
        vec![Box::new(crate::AllowAllAuthenticator { reason: "test" })],
        SHORT_HEADER_READ_TIMEOUT,
    )
    .await
}

/// Asserts that the server closes `conn` within a few seconds.
async fn assert_closed_by_server(conn: &mut tokio::net::TcpStream) {
    use tokio::io::AsyncReadExt as _;

    let mut buf = [0; 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Ok(1..) = conn.read(&mut buf).await {}
    })
    .await
    .expect("the server did not close the connection");
}

#[tokio::test]
async fn test_a_silent_connection_ends() {
    let stub = run_stub_varlink_socket(false);
    let server = run_impatient_test_server(&stub).await;
    let mut conn = tokio::net::TcpStream::connect(server.addr).await.unwrap();

    assert_closed_by_server(&mut conn).await;
}

#[tokio::test]
async fn test_slow_request_headers_end_the_connection() {
    use tokio::io::AsyncWriteExt as _;

    let stub = run_stub_varlink_socket(false);
    let server = run_impatient_test_server(&stub).await;
    let mut conn = tokio::net::TcpStream::connect(server.addr).await.unwrap();
    conn.write_all(b"GET /hea").await.unwrap();

    assert_closed_by_server(&mut conn).await;
}

#[tokio::test]
async fn test_an_idle_kept_alive_connection_ends() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let stub = run_stub_varlink_socket(false);
    let server = run_impatient_test_server(&stub).await;
    let mut conn = tokio::net::TcpStream::connect(server.addr).await.unwrap();
    conn.write_all(b"GET /health HTTP/1.1\r\nHost: bridge\r\n\r\n")
        .await
        .unwrap();

    let mut response = Vec::new();
    let mut buf = [0; 1024];
    while !response.ends_with(b"\r\n\r\n") {
        let n = conn.read(&mut buf).await.unwrap();
        assert!(n > 0, "closed before the response was complete");
        response.extend_from_slice(&buf[..n]);
    }
    let response = String::from_utf8(response).unwrap().to_ascii_lowercase();
    assert!(response.starts_with("http/1.1 200"), "{response}");
    // otherwise the close below would not be the timeout
    assert!(!response.contains("connection: close"), "{response}");

    assert_closed_by_server(&mut conn).await;
}

/// Checks that the timeout does not end an upgraded connection.
#[tokio::test]
async fn test_an_idle_websocket_stays_open() {
    let stub = run_stub_varlink_socket(true);
    let server = run_impatient_test_server(&stub).await;
    let url = format!("ws://{}/ws/services/io.test.Stub", server.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");

    tokio::time::sleep(SHORT_HEADER_READ_TIMEOUT * 3).await;

    ws.close(None).await.expect("WS close failed");
    assert_ws_closed_cleanly(&mut ws).await;
}

/// Checks that the timeout does not end a request that waits for its reply.
#[tokio::test]
async fn test_a_slow_varlink_reply_is_not_timed_out() {
    use tokio::io::{AsyncBufReadExt as _, AsyncWriteExt as _};

    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let path = tmpdir.path().join("io.test.Stub");
    let listener = tokio::net::UnixListener::bind(&path).expect("failed to bind stub socket");
    let handle = tokio::spawn(async move {
        let (conn, _) = listener.accept().await.unwrap();
        let (rd, mut wr) = tokio::io::split(conn);
        let mut call = Vec::new();
        tokio::io::BufReader::new(rd)
            .read_until(0, &mut call)
            .await
            .unwrap();
        tokio::time::sleep(SHORT_HEADER_READ_TIMEOUT * 3).await;
        wr.write_all(b"{\"parameters\":{\"answer\":42}}\0")
            .await
            .unwrap();
    });
    let stub = StubVarlinkSocket {
        _tmpdir: tmpdir,
        path,
        handle,
    };
    let server = run_impatient_test_server(&stub).await;

    let res = Client::new()
        .post(format!(
            "http://{}/call/io.test.Stub/io.test.Stub.Slow",
            server.addr
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("call failed");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("reply is not JSON");
    assert_eq!(body, json!({"answer": 42}));
}

#[tokio::test]
async fn test_ws_close_from_client_is_answered() {
    let stub = run_stub_varlink_socket(true);
    let (_server, mut ws) = connect_stub_ws(&stub).await;

    ws.close(None).await.expect("WS close failed");

    assert_ws_closed_cleanly(&mut ws).await;
}

/// An empty message is the client's end of input: the service sees EOF
/// and what it sends after that still reaches the client.
#[tokio::test]
async fn test_ws_empty_message_half_closes_the_varlink_socket() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let path = tmpdir.path().join("io.test.Stub");
    let listener = tokio::net::UnixListener::bind(&path).expect("failed to bind stub socket");
    // answers only once its input has ended
    let service = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut input = Vec::new();
        conn.read_to_end(&mut input).await.unwrap();
        conn.write_all(b"got: ").await.unwrap();
        conn.write_all(&input).await.unwrap();
    });
    let server = run_test_server(path.to_str().expect("stub path not utf8")).await;
    let url = format!("ws://{}/ws/services/io.test.Stub", server.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");

    ws.send(WsMsg::Binary(b"request".to_vec().into()))
        .await
        .unwrap();
    ws.send(WsMsg::Binary(Vec::new().into())).await.unwrap();

    let mut got = Vec::new();
    loop {
        match ws.next().await.expect("no close frame").expect("WS recv") {
            WsMsg::Binary(data) => got.extend_from_slice(&data),
            WsMsg::Close(_) => break,
            other => panic!("unexpected message {other:?}"),
        }
    }
    assert_eq!(got, b"got: request");
    service.await.unwrap();
}

/// The half-close on an upgraded connection, which is what a piped
/// `varlinkctl call --upgrade` does.
#[tokio::test]
async fn test_ws_empty_message_half_closes_an_upgraded_connection() {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

    /// Collect binary messages until `want` bytes are there.
    async fn ws_read_bytes(ws: &mut WsStream, want: usize) -> Vec<u8> {
        let mut got = Vec::new();
        while got.len() < want {
            match ws.next().await.expect("WS ended early").expect("WS recv") {
                WsMsg::Binary(data) => got.extend_from_slice(&data),
                other => panic!("unexpected message {other:?}"),
            }
        }
        got
    }

    const UPGRADE_REQUEST: &[u8] = b"{\"method\":\"io.test.Stub.Upload\",\"upgrade\":true}\0";
    const UPGRADE_REPLY: &[u8] = b"{\"parameters\":{}}\0";

    let tmpdir = tempfile::tempdir().expect("failed to create tempdir");
    let path = tmpdir.path().join("io.test.Stub");
    let listener = tokio::net::UnixListener::bind(&path).expect("failed to bind stub socket");
    let service = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut request = vec![0; UPGRADE_REQUEST.len()];
        conn.read_exact(&mut request).await.unwrap();
        assert_eq!(request, UPGRADE_REQUEST);
        conn.write_all(UPGRADE_REPLY).await.unwrap();
        // from here on it is raw bytes without any NUL
        let mut ping = [0; 4];
        conn.read_exact(&mut ping).await.unwrap();
        assert_eq!(&ping, b"ping");
        conn.write_all(b"pong").await.unwrap();
        // answers only once its input has ended
        let mut input = Vec::new();
        conn.read_to_end(&mut input).await.unwrap();
        conn.write_all(b"got: ").await.unwrap();
        conn.write_all(&input).await.unwrap();
    });
    let server = run_test_server(path.to_str().expect("stub path not utf8")).await;
    let url = format!("ws://{}/ws/services/io.test.Stub", server.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");

    ws.send(WsMsg::Binary(UPGRADE_REQUEST.to_vec().into()))
        .await
        .unwrap();
    assert_eq!(
        ws_read_bytes(&mut ws, UPGRADE_REPLY.len()).await,
        UPGRADE_REPLY
    );
    // The "pong" has no NUL, so it only gets here before the service is
    // done if the bridge really took the connection as upgraded.
    ws.send(WsMsg::Binary(b"ping".to_vec().into()))
        .await
        .unwrap();
    assert_eq!(ws_read_bytes(&mut ws, 4).await, b"pong");

    ws.send(WsMsg::Binary(b"payload".to_vec().into()))
        .await
        .unwrap();
    ws.send(WsMsg::Binary(Vec::new().into())).await.unwrap();

    let mut got = Vec::new();
    loop {
        match ws.next().await.expect("no close frame").expect("WS recv") {
            WsMsg::Binary(data) => got.extend_from_slice(&data),
            WsMsg::Close(_) => break,
            other => panic!("unexpected message {other:?}"),
        }
    }
    assert_eq!(got, b"got: payload");
    service.await.unwrap();
}

#[tokio::test]
async fn test_ws_close_when_varlink_socket_closes() {
    let stub = run_stub_varlink_socket(false);
    let (_server, mut ws) = connect_stub_ws(&stub).await;

    assert_ws_closed_cleanly(&mut ws).await;
}

#[test_with::path(/run/systemd/userdb/io.systemd.Multiplexer)]
#[tokio::test]
async fn test_ws_userdb_get_user_record_more() {
    let server = run_test_server("/run/systemd/userdb").await;
    let url = format!("ws://{}/ws/services/io.systemd.Multiplexer", server.addr);
    let (mut ws, _) = tokio_tungstenite::connect_async(&url)
        .await
        .expect("WS connect failed");

    // Send varlink "more" call as binary frame (NUL-delimited)
    let mut msg = r#"{
        "method": "io.systemd.UserDatabase.GetUserRecord",
        "parameters": {"service": "io.systemd.Multiplexer"},
        "more": true
    }"#
    .as_bytes()
    .to_vec();
    msg.push(0);
    ws.send(WsMsg::Binary(msg.into()))
        .await
        .expect("WS send failed");

    let mut users = Vec::new();
    loop {
        let Some(Ok(msg)) = ws.next().await else {
            break;
        };
        let data = msg.into_data();
        let json_bytes = data.strip_suffix(&[0]).unwrap_or(&data);
        if json_bytes.is_empty() {
            continue;
        }
        let body: Value = serde_json::from_slice(json_bytes).expect("response not valid JSON");

        if body.get("error").is_some() {
            break;
        }
        let name = body["parameters"]["record"]["userName"]
            .as_str()
            .expect("userName missing from user record");
        users.push(name.to_string());

        if !body
            .get("continues")
            .and_then(Value::as_bool)
            .unwrap_or(false)
        {
            break;
        }
    }

    // we expect at least root + current user
    assert!(
        users.len() >= 2,
        "expected at least 2 user records, got users {users:#?}"
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlink_conn_cache_reuses_connection() {
    let sockets = Arc::new(VarlinkSockets::from_socket_dir("/run/systemd").unwrap());
    let state = AppState {
        varlink_sockets: sockets,
        authenticators: Arc::new(Vec::new()),
    };
    let cache = VarlinkConnCache::new(None);

    let hostname = service("io.systemd.Hostname");
    let conn1 = get_varlink_connection(&hostname, &state, &cache)
        .await
        .unwrap();
    let conn2 = get_varlink_connection(&hostname, &state, &cache)
        .await
        .unwrap();
    assert!(
        Arc::ptr_eq(&conn1, &conn2),
        "expected cached connection to be reused"
    );

    // different socket gets a different connection
    let manager = service("io.systemd.Manager");
    let conn3 = get_varlink_connection(&manager, &state, &cache)
        .await
        .unwrap();
    assert!(
        !Arc::ptr_eq(&conn1, &conn3),
        "different sockets should have different connections"
    );
}

/// Parse a JSON text sequence (RFC 7464) body into a Vec of JSON values.
/// Each record is RS (0x1E) + JSON + LF.
fn parse_json_seq(body: &[u8]) -> Vec<Value> {
    body.split(|&b| b == 0x1e)
        .filter(|chunk| !chunk.is_empty())
        .map(|chunk| {
            let trimmed = chunk.strip_suffix(b"\n").unwrap_or(chunk);
            serde_json::from_slice(trimmed).expect("json-seq record is not valid JSON")
        })
        .collect()
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_jsonseq_hostname_describe() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe?more=true",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json-seq")
    );

    let body = res.bytes().await.expect("failed to read body");
    let records = parse_json_seq(&body);

    // non-streaming method: exactly one record
    assert_eq!(
        records.len(),
        1,
        "expected 1 json-seq record, got {records:#?}"
    );
    assert_eq!(records[0]["KernelRelease"], expected_kernel_release());
}

#[test_with::path(/run/systemd/userdb/io.systemd.Multiplexer)]
#[tokio::test]
async fn test_jsonseq_userdb_get_user_record_more() {
    let server = run_test_server("/run/systemd/userdb").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.UserDatabase.GetUserRecord?service=io.systemd.Multiplexer&more=true",
            server.addr,
        ))
        .json(&json!({"service": "io.systemd.Multiplexer"}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    assert_eq!(
        res.headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok()),
        Some("application/json-seq")
    );

    let body = res.bytes().await.expect("failed to read body");
    let records = parse_json_seq(&body);

    let users: Vec<&str> = records
        .iter()
        .filter_map(|r| r["record"]["userName"].as_str())
        .collect();

    // we expect at least root + current user
    assert!(
        users.len() >= 2,
        "expected at least 2 user records, got {users:#?}"
    );
    assert!(users.contains(&"root"), "root user not found in {users:#?}");
}

#[test_with::executable(varlinkctl)]
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlinkctl_helper_hostname_describe() {
    let server = run_test_server("/run/systemd").await;
    let bridge_url = format!("http://{}/ws/services/io.systemd.Hostname", server.addr);
    let output = run_varlinkctl_call(
        &bridge_url,
        "io.systemd.Hostname.Describe",
        "{}",
        false,
        &[],
    )
    .await;
    assert_describe_reply(&output);

    // an incomplete close handshake still delivers the reply, it only
    // shows up as a warning from the helper
    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(!stderr.contains("WARN"), "unexpected warning: {stderr}");
}

#[test_with::executable(varlinkctl)]
#[test_with::path(/run/systemd/userdb/io.systemd.Multiplexer)]
#[tokio::test]
async fn test_varlinkctl_helper_userdb_get_user_record() {
    let server = run_test_server("/run/systemd/userdb").await;
    let bridge_url = format!("http://{}/ws/services/io.systemd.Multiplexer", server.addr);
    let output = run_varlinkctl_call(
        &bridge_url,
        "io.systemd.UserDatabase.GetUserRecord",
        r#"{"service":"io.systemd.Multiplexer"}"#,
        true,
        &[],
    )
    .await;

    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        output.status.success(),
        "varlinkctl failed (stderr: {stderr})"
    );

    let stdout = String::from_utf8(output.stdout).expect("invalid UTF-8 in varlinkctl output");
    let mut users = Vec::new();
    for line in stdout.lines() {
        // varlinkctl uses JSON Text Sequences (RFC 7464): each record is
        // prefixed with U+001E (Record Separator)
        let line = line.trim().trim_start_matches('\x1e');
        if line.is_empty() {
            continue;
        }
        let body: Value =
            serde_json::from_str(line).expect("varlinkctl output not valid JSON: {e}: {line:?}");
        if let Some(name) = body["record"]["userName"].as_str() {
            users.push(name.to_string());
        }
    }

    // we expect at least root + current user
    assert!(
        users.len() >= 2,
        "expected at least 2 user records, got users {users:#?}"
    );
}

struct TestPki {
    _tmpdir: tempfile::TempDir,
    ca_cert_pem: Vec<u8>,
    server_cert_path: std::path::PathBuf,
    server_key_path: std::path::PathBuf,
    ca_cert_path: std::path::PathBuf,
    client_cert_path: std::path::PathBuf,
    client_key_path: std::path::PathBuf,
    client_cert_pem: Vec<u8>,
    client_key_pem: Vec<u8>,
}

impl TestPki {
    /// Returns the server certificate and its key as one pair.
    fn server_cert(&self) -> tls::ServerCert {
        tls::ServerCert {
            cert: self.server_cert_path.clone(),
            key: self.server_key_path.clone(),
        }
    }
}

#[rustfmt::skip]
fn make_test_pki() -> TestPki {
    use std::process::Command;

    let tmpdir = tempfile::tempdir().unwrap();
    let d = tmpdir.path();

    let openssl = |args: &[&str]| {
        let out = Command::new("openssl").args(args).output().unwrap();
        assert!(
            out.status.success(),
            "openssl {args:?} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    };

    // CA key + self-signed cert
    openssl(&[
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", d.join("ca-key.pem").to_str().unwrap(),
        "-out",    d.join("ca.pem").to_str().unwrap(),
        "-subj",   "/CN=Test CA",
        "-days",   "365",
    ]);

    // Server key + CSR + cert signed by CA (with SAN)
    openssl(&[
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", d.join("server-key.pem").to_str().unwrap(),
        "-out",    d.join("server.csr").to_str().unwrap(),
        "-subj",   "/CN=localhost",
        "-addext", "subjectAltName=DNS:localhost",
    ]);
    openssl(&[
        "x509", "-req",
        "-in",      d.join("server.csr").to_str().unwrap(),
        "-CA",      d.join("ca.pem").to_str().unwrap(),
        "-CAkey",   d.join("ca-key.pem").to_str().unwrap(),
        "-CAcreateserial",
        "-out",     d.join("server-cert.pem").to_str().unwrap(),
        "-days",    "365",
        "-copy_extensions", "copy",
    ]);

    // Client key + CSR + cert signed by CA
    openssl(&[
        "req", "-newkey", "rsa:2048", "-nodes",
        "-keyout", d.join("client-key.pem").to_str().unwrap(),
        "-out",    d.join("client.csr").to_str().unwrap(),
        "-subj",   "/CN=test-client",
    ]);
    openssl(&[
        "x509", "-req",
        "-in",      d.join("client.csr").to_str().unwrap(),
        "-CA",      d.join("ca.pem").to_str().unwrap(),
        "-CAkey",   d.join("ca-key.pem").to_str().unwrap(),
        "-CAcreateserial",
        "-out",     d.join("client-cert.pem").to_str().unwrap(),
        "-days",    "365",
    ]);

    TestPki {
        ca_cert_pem:       std::fs::read(d.join("ca.pem")).unwrap(),
        server_cert_path:  d.join("server-cert.pem"),
        server_key_path:   d.join("server-key.pem"),
        ca_cert_path:      d.join("ca.pem"),
        client_cert_path:  d.join("client-cert.pem"),
        client_key_path:   d.join("client-key.pem"),
        client_cert_pem:   std::fs::read(d.join("client-cert.pem")).unwrap(),
        client_key_pem:    std::fs::read(d.join("client-key.pem")).unwrap(),
        _tmpdir: tmpdir,
    }
}

async fn run_test_tls_server(
    varlink_sockets_path: &str,
    tls_config: TlsConfig,
) -> TestServer<std::net::SocketAddr> {
    // mirror the production mTLS-only path: the client is verified during
    // the TLS handshake, no per-request HTTP authentication
    run_test_tls_server_with_auth(
        varlink_sockets_path,
        tls_config,
        vec![Box::new(crate::AllowAllAuthenticator { reason: "test" })],
    )
    .await
}

async fn run_test_tls_server_with_auth(
    varlink_sockets_path: &str,
    tls_config: TlsConfig,
    authenticators: Vec<Box<dyn Authenticator>>,
) -> TestServer<std::net::SocketAddr> {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind to random port failed");
    let addr = listener
        .local_addr()
        .expect("failed to extract local address");

    let varlink_sockets_path = varlink_sockets_path.to_string();
    let handle = tokio::spawn(async move {
        start_server(
            Transport::Tcp(listener),
            Some(tls_config),
            varlink_sockets_at(&varlink_sockets_path),
            authenticators,
            HEADER_READ_TIMEOUT,
        )
        .await
        .expect("server failed");
    });

    TestServer { handle, addr }
}

#[test_with::executable(openssl)]
#[tokio::test]
async fn test_tls_basic_connection() {
    let pki = make_test_pki();
    let varlink_dir = tempfile::tempdir().unwrap();

    let tls = load_tls_config(&[pki.server_cert()], None, false).unwrap();

    let server = run_test_tls_server(varlink_dir.path().to_str().unwrap(), tls).await;
    let ca_cert = reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap();
    let client = Client::builder()
        .add_root_certificate(ca_cert)
        .resolve("localhost", server.addr)
        .build()
        .unwrap();

    let res = client
        .get(format!("https://localhost:{}/health", server.addr.port()))
        .send()
        .await
        .expect("TLS connection failed");
    assert_eq!(res.status(), 200);
}

#[test_with::executable(openssl)]
#[tokio::test]
async fn test_mtls_accepts_client_cert_and_rejects_without() {
    init_test_logger();

    let pki = make_test_pki();
    let varlink_dir = tempfile::tempdir().unwrap();

    let tls = load_tls_config(
        &[pki.server_cert()],
        Some(pki.ca_cert_path.to_str().unwrap()),
        true,
    )
    .unwrap();

    let server = run_test_tls_server(varlink_dir.path().to_str().unwrap(), tls).await;
    // Without a client certificate the TLS handshake is rejected
    let ca_cert = reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap();
    let client_no_cert = Client::builder()
        .add_root_certificate(ca_cert)
        .resolve("localhost", server.addr)
        .build()
        .unwrap();

    let result = client_no_cert
        .get(format!("https://localhost:{}/health", server.addr.port()))
        .send()
        .await;
    assert!(
        result.is_err(),
        "connection without client cert should fail with mTLS"
    );

    // With a valid client certificate the request succeeds
    let ca_cert = reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap();
    let identity =
        reqwest::Identity::from_pkcs8_pem(&pki.client_cert_pem, &pki.client_key_pem).unwrap();
    let client_with_cert = Client::builder()
        .add_root_certificate(ca_cert)
        .identity(identity)
        .resolve("localhost", server.addr)
        .build()
        .unwrap();

    let res = client_with_cert
        .get(format!("https://localhost:{}/health", server.addr.port()))
        .send()
        .await
        .expect("mTLS connection with client cert failed");
    assert_eq!(res.status(), 200);

    // Verify that the mTLS connection was logged with the client cert subject
    let logs = TEST_LOG_MESSAGES.lock().unwrap();
    assert!(
        logs.iter()
            .any(|msg| msg.contains("[INFO] New TLS connection from")
                && msg.contains("client cert: CN=\"test-client\"")),
        "expected mTLS connection log with client cert subject, got: {logs:?}"
    );
}

/// A credential that does not exist yet resolves to no path at all, so the
/// expected location has to be watched instead or the CA could never arrive.
#[test_with::executable(openssl)]
#[test]
fn test_mtls_watches_trust_credential_before_it_exists() {
    let pki = make_test_pki();
    let creds_dir = tempfile::tempdir().unwrap();
    let cred = |id: &str| creds_dir.path().join(id);
    std::fs::copy(
        &pki.server_cert_path,
        cred("varlink-httpd.tls.certificate.server"),
    )
    .unwrap();
    std::fs::copy(&pki.server_key_path, cred("varlink-httpd.tls.key.server")).unwrap();

    let tls = resolve_tls_config(&[], None, Some(&creds(&creds_dir)), true).unwrap();

    let trust = tls.client_trust.expect("mTLS must carry a trust store");
    assert_eq!(
        trust.path.as_deref(),
        Some(creds_dir.path().join("trust").as_path())
    );
}

/// A file that is still there but yields no CA is a mistake or a refresh
/// caught mid-write, so the CAs already loaded stay. Removing the file is the
/// way to withdraw trust, and `test_mtls_trust_reloads_when_ca_appears_and_vanishes`
/// covers that.
#[test_with::executable(openssl)]
#[test]
fn test_mtls_unusable_trust_file_keeps_the_previous_cas() {
    let pki = make_test_pki();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust");

    std::fs::copy(&pki.ca_cert_path, &path).unwrap();
    let trust = crate::ClientTrust::new(Some(path.to_str().unwrap()));
    assert_eq!(trust.cas().len(), 1);

    for (what, content) in [
        ("empty", b"".as_slice()),
        ("not PEM at all", b"nonsense\n"),
        (
            "a PEM block that fails to decode",
            b"-----BEGIN CERTIFICATE-----\nnot base64!!\n-----END CERTIFICATE-----\n",
        ),
    ] {
        std::fs::write(&path, content).unwrap();
        assert_eq!(
            trust.cas().len(),
            1,
            "a file that is {what} must keep the CA already loaded"
        );
    }
}

/// A refresh that truncates before writing can be read at zero bytes, and
/// both halves can fall inside one mtime tick. Caching that read would keep
/// the stale trust store in place after the real content landed.
#[test_with::executable(openssl)]
#[test]
fn test_mtls_empty_trust_file_is_not_cached() {
    let pki = make_test_pki();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("trust");

    std::fs::write(&path, b"").unwrap();
    let trust = crate::ClientTrust::new(Some(path.to_str().unwrap()));
    assert_eq!(trust.cas().len(), 0, "an empty file must trust nothing");

    // Rewind the mtime to what the empty read saw, standing in for a write
    // that lands within the same tick.
    let mtime = path.metadata().unwrap().modified().unwrap();
    std::fs::copy(&pki.ca_cert_path, &path).unwrap();
    std::fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(mtime))
        .unwrap();

    assert_eq!(
        trust.cas().len(),
        1,
        "the CA that arrived must be picked up, not shadowed by the empty read"
    );
}

/// The CA may show up after start, when systemd refreshes credentials on
/// reload. It has to take effect without restarting the listener, and
/// removing it again has to take effect just as immediately.
#[test_with::executable(openssl)]
#[tokio::test]
async fn test_mtls_trust_reloads_when_ca_appears_and_vanishes() {
    let pki = make_test_pki();
    let varlink_dir = tempfile::tempdir().unwrap();
    let creds_dir = tempfile::tempdir().unwrap();
    let ca_path = creds_dir.path().join("trust");

    // enabled, but the CA is not there yet
    let tls = load_tls_config(&[pki.server_cert()], Some(ca_path.to_str().unwrap()), true).unwrap();

    let server = run_test_tls_server(varlink_dir.path().to_str().unwrap(), tls).await;
    let url = format!("https://localhost:{}/health", server.addr.port());
    let client = || {
        Client::builder()
            .add_root_certificate(reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap())
            .identity(
                reqwest::Identity::from_pkcs8_pem(&pki.client_cert_pem, &pki.client_key_pem)
                    .unwrap(),
            )
            .resolve("localhost", server.addr)
            .build()
            .unwrap()
    };

    assert!(
        client().get(&url).send().await.is_err(),
        "must reject before the CA exists"
    );

    std::fs::copy(&pki.ca_cert_path, &ca_path).unwrap();
    let res = client()
        .get(&url)
        .send()
        .await
        .expect("must accept once the CA appears");
    assert_eq!(res.status(), 200);

    std::fs::remove_file(&ca_path).unwrap();
    assert!(
        client().get(&url).send().await.is_err(),
        "must reject again once the CA is removed"
    );
}

/// mTLS may be enabled before the CA credential arrives. Until it does the
/// trust store is empty, and an empty store must reject rather than accept.
#[test_with::executable(openssl)]
#[tokio::test]
async fn test_mtls_without_ca_rejects_every_client() {
    let pki = make_test_pki();
    let varlink_dir = tempfile::tempdir().unwrap();

    let tls = load_tls_config(&[pki.server_cert()], None, true).unwrap();

    let server = run_test_tls_server(varlink_dir.path().to_str().unwrap(), tls).await;
    let url = format!("https://localhost:{}/health", server.addr.port());

    for (what, identity) in [
        ("no client cert", None),
        (
            "a client cert signed by the CA we have not been given",
            Some(
                reqwest::Identity::from_pkcs8_pem(&pki.client_cert_pem, &pki.client_key_pem)
                    .unwrap(),
            ),
        ),
    ] {
        let ca_cert = reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap();
        let mut builder = Client::builder()
            .add_root_certificate(ca_cert)
            .resolve("localhost", server.addr);
        if let Some(identity) = identity {
            builder = builder.identity(identity);
        }
        let result = builder.build().unwrap().get(&url).send().await;
        assert!(
            result.is_err(),
            "mTLS with an unconfigured CA must reject, but {what} was accepted"
        );
    }
}

#[test_with::executable(openssl)]
#[tokio::test]
async fn test_tls_credentials_directory_fallback() {
    let pki = make_test_pki();

    let creds_dir = tempfile::tempdir().unwrap();
    let cred = |id: &str| creds_dir.path().join(id);
    std::fs::copy(
        &pki.server_cert_path,
        cred("varlink-httpd.tls.certificate.server"),
    )
    .unwrap();
    std::fs::copy(&pki.server_key_path, cred("varlink-httpd.tls.key.server")).unwrap();

    // No CLI flags; resolve_tls_config should pick up creds from the directory
    let tls = resolve_tls_config(&[], None, Some(&creds(&creds_dir)), false)
        .expect("credentials directory fallback failed");

    let varlink_dir = tempfile::tempdir().unwrap();
    let server = run_test_tls_server(varlink_dir.path().to_str().unwrap(), tls).await;
    let ca_cert = reqwest::Certificate::from_pem(&pki.ca_cert_pem).unwrap();
    let client = Client::builder()
        .add_root_certificate(ca_cert)
        .resolve("localhost", server.addr)
        .build()
        .unwrap();

    let res = client
        .get(format!("https://localhost:{}/health", server.addr.port()))
        .send()
        .await
        .expect("TLS via credentials directory failed");
    assert_eq!(res.status(), 200);
}

#[test_with::executable(openssl)]
#[test_with::executable(varlinkctl)]
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlinkctl_helper_mtls_hostname_describe() {
    let pki = make_test_pki();

    let tls = load_tls_config(
        &[pki.server_cert()],
        Some(pki.ca_cert_path.to_str().unwrap()),
        true,
    )
    .unwrap();

    let server = run_test_tls_server("/run/systemd", tls).await;
    let fake_xdg_home = tempfile::tempdir().unwrap();
    let tls_dir = fake_xdg_home.path().join("varlinkctl-http");
    std::fs::create_dir_all(&tls_dir).unwrap();
    std::fs::copy(&pki.client_cert_path, tls_dir.join("client-cert-file")).unwrap();
    std::fs::copy(&pki.client_key_path, tls_dir.join("client-key-file")).unwrap();
    std::fs::copy(&pki.ca_cert_path, tls_dir.join("server-ca-file")).unwrap();

    let bridge_url = format!(
        "https://localhost:{}/ws/services/io.systemd.Hostname",
        server.addr.port()
    );

    let output = run_varlinkctl_call(
        &bridge_url,
        "io.systemd.Hostname.Describe",
        "{}",
        false,
        &[("XDG_CONFIG_HOME", fake_xdg_home.path())],
    )
    .await;
    assert_describe_reply(&output);
}

#[test_with::executable(openssl)]
#[test_with::executable(varlinkctl)]
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlinkctl_helper_mtls_no_client_cert() {
    let pki = make_test_pki();

    let tls = load_tls_config(
        &[pki.server_cert()],
        Some(pki.ca_cert_path.to_str().unwrap()),
        true,
    )
    .unwrap();

    let server = run_test_tls_server("/run/systemd", tls).await;
    // Provide the server CA (so the client trusts the server) but NO client cert/key
    let fake_xdg_home = tempfile::tempdir().unwrap();
    let tls_dir = fake_xdg_home.path().join("varlinkctl-http");
    std::fs::create_dir_all(&tls_dir).unwrap();
    std::fs::copy(&pki.ca_cert_path, tls_dir.join("server-ca-file")).unwrap();

    let bridge_url = format!(
        "https://localhost:{}/ws/services/io.systemd.Hostname",
        server.addr.port()
    );

    let output = run_varlinkctl_call(
        &bridge_url,
        "io.systemd.Hostname.Describe",
        "{}",
        false,
        &[("XDG_CONFIG_HOME", fake_xdg_home.path())],
    )
    .await;

    let stderr = std::str::from_utf8(&output.stderr).unwrap();
    assert!(
        !output.status.success(),
        "expected failure without client cert, but helper succeeded"
    );
    assert!(
        stderr.contains("check client cert if server requires mTLS"),
        "expected mTLS hint in error, got: {stderr}"
    );
}

/// Writes a self-signed certificate made by `openssl req` with `key_args`
/// to `<name>.pem` in `dir`, and its key to `<name>-key.pem`.
fn self_signed_with_openssl(
    dir: &std::path::Path,
    name: &str,
    key_args: &[&str],
) -> tls::ServerCert {
    let pair = tls::ServerCert {
        cert: dir.join(format!("{name}.pem")),
        key: dir.join(format!("{name}-key.pem")),
    };
    let mut args = vec![
        "req",
        "-x509",
        "-nodes",
        "-subj",
        "/CN=localhost",
        "-days",
        "1",
    ];
    args.extend(["-keyout", pair.key.to_str().unwrap()]);
    args.extend(["-out", pair.cert.to_str().unwrap()]);
    args.extend(key_args);
    let out = std::process::Command::new("openssl")
        .args(&args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?} failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    pair
}

/// `openssl req` arguments for an Ed25519 key.
const ED25519: &[&str] = &["-newkey", "ed25519"];
/// `openssl req` arguments for an ECDSA P-384 key.
const P384: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384"];
/// `openssl req` arguments for an ECDSA P-256 key.
const P256: &[&str] = &["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"];

#[test_with::executable(openssl)]
#[test]
fn test_tls_flags_replace_the_credentials() {
    let dir = tempfile::tempdir().unwrap();
    let certs = vec![
        self_signed_with_openssl(dir.path(), "ed25519", ED25519),
        self_signed_with_openssl(dir.path(), "p384", P384),
    ];
    let creds_dir = tempfile::tempdir().unwrap();
    for name in [
        "varlink-httpd.tls.certificate.a",
        "varlink-httpd.tls.key.a",
        "varlink-httpd.tls.certificate.unpaired",
    ] {
        std::fs::write(creds_dir.path().join(name), b"not PEM").unwrap();
    }

    resolve_tls_config(&certs, None, Some(&creds(&creds_dir)), false)
        .expect("the certificates on the command line must be used");
}

#[test_with::executable(openssl)]
#[test]
fn test_tls_flags_check_every_pair() {
    let dir = tempfile::tempdir().unwrap();
    let ed25519 = self_signed_with_openssl(dir.path(), "ed25519", ED25519);
    let p384 = self_signed_with_openssl(dir.path(), "p384", P384);
    let p256 = self_signed_with_openssl(dir.path(), "p256", P256);
    let swapped = tls::ServerCert {
        cert: p384.cert.clone(),
        key: ed25519.key.clone(),
    };

    for (certs, expected) in [
        (
            vec![ed25519.clone(), swapped],
            format!(
                "certificate {} and key {} do not match",
                p384.cert.display(),
                ed25519.key.display()
            ),
        ),
        (
            vec![ed25519, p384.clone(), p256.clone()],
            format!(
                "certificates {} and {} have keys of the same type, \
                 and only one certificate per key type can be served",
                p384.cert.display(),
                p256.cert.display()
            ),
        ),
    ] {
        let Err(err) = resolve_tls_config(&certs, None, None, false) else {
            panic!("{certs:?} must be refused");
        };
        assert_eq!(err.to_string(), expected);
    }
}

/// `openssl req` arguments for an RSA key.
const RSA: &[&str] = &["-newkey", "rsa:2048"];

/// Writes a self-signed certificate made with `key_args` to the credential
/// `cert` in `creds_dir`, and its key to the credential `key`.
fn credential_pair(
    creds_dir: &std::path::Path,
    cert: &str,
    key: &str,
    key_args: &[&str],
) -> tls::ServerCert {
    let scratch = tempfile::tempdir().unwrap();
    let generated = self_signed_with_openssl(scratch.path(), "pair", key_args);
    let pair = tls::ServerCert {
        cert: creds_dir.join(cert),
        key: creds_dir.join(key),
    };
    std::fs::rename(generated.cert, &pair.cert).unwrap();
    std::fs::rename(generated.key, &pair.key).unwrap();
    pair
}

#[test_with::executable(openssl)]
#[test]
fn test_tls_named_credentials_are_paired_in_order() {
    let creds_dir = tempfile::tempdir().unwrap();
    let dir = creds_dir.path();
    let b = credential_pair(
        dir,
        "varlink-httpd.tls.certificate.b",
        "varlink-httpd.tls.key.b",
        P384,
    );
    let a = credential_pair(
        dir,
        "varlink-httpd.tls.certificate.a",
        "varlink-httpd.tls.key.a",
        RSA,
    );
    // no name after the prefix, so not a named credential
    std::fs::write(dir.join("varlink-httpd.tls.certificate"), b"not PEM").unwrap();

    assert_eq!(crate::credential_certs(&creds(dir)).unwrap(), [a, b]);
    resolve_tls_config(&[], None, Some(&creds(dir)), false)
        .expect("the named credentials must be served");
}

#[test]
fn test_tls_unpaired_named_credentials_are_rejected() {
    let unpaired = "unpaired certificate credentials";
    let why = "(missing from the credstore, or it could not be decrypted)";
    for (present, expected) in [
        (
            &["varlink-httpd.tls.certificate.mldsa87"][..],
            format!(
                "{unpaired}: varlink-httpd.tls.certificate.mldsa87 has no key, \
                 varlink-httpd.tls.key.mldsa87 was not passed to the service {why}"
            ),
        ),
        (
            &["varlink-httpd.tls.key.mldsa87"],
            format!(
                "{unpaired}: varlink-httpd.tls.key.mldsa87 has no certificate, \
                 varlink-httpd.tls.certificate.mldsa87 was not passed to the service {why}"
            ),
        ),
        (
            &[
                "varlink-httpd.tls.key.mldsa87",
                "varlink-httpd.tls.certificate.ed25519",
            ],
            format!(
                "{unpaired}: varlink-httpd.tls.certificate.ed25519 has no key, \
                 varlink-httpd.tls.key.ed25519 was not passed to the service\
                 ; varlink-httpd.tls.key.mldsa87 has no certificate, \
                 varlink-httpd.tls.certificate.mldsa87 was not passed to the service {why}"
            ),
        ),
    ] {
        let creds_dir = tempfile::tempdir().unwrap();
        // complete pairs do not make up for the unpaired ones
        for name in [
            "varlink-httpd.tls.certificate.p384",
            "varlink-httpd.tls.key.p384",
        ]
        .iter()
        .chain(present)
        {
            std::fs::write(creds_dir.path().join(name), b"").unwrap();
        }
        let Err(err) = resolve_tls_config(&[], None, Some(&creds(&creds_dir)), false) else {
            panic!("{present:?} must be refused");
        };
        assert_eq!(format!("{err:#}"), expected);
    }
}

#[test]
fn test_tls_unlistable_credentials_directory_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let not_a_dir = dir.path().join("credentials");
    std::fs::write(&not_a_dir, b"").unwrap();

    let Err(err) = resolve_tls_config(&[], None, Some(&creds(&not_a_dir)), false) else {
        panic!("a credentials directory that is a file must be refused");
    };
    assert_eq!(
        err.to_string(),
        format!("listing the credentials in {}", not_a_dir.display())
    );
}

#[test_with::executable(openssl)]
#[test]
fn test_tls_named_credentials_of_the_same_key_type_are_rejected() {
    let creds_dir = tempfile::tempdir().unwrap();
    let dir = creds_dir.path();
    let p384 = credential_pair(
        dir,
        "varlink-httpd.tls.certificate.p384",
        "varlink-httpd.tls.key.p384",
        P384,
    );
    let p256 = credential_pair(
        dir,
        "varlink-httpd.tls.certificate.p256",
        "varlink-httpd.tls.key.p256",
        P256,
    );

    let Err(err) = resolve_tls_config(&[], None, Some(&creds(dir)), false) else {
        panic!("P-384 and P-256 credentials must be refused");
    };
    let messages: Vec<String> = err.chain().take(2).map(ToString::to_string).collect();
    assert_eq!(
        messages,
        [
            "loading the certificate credentials".to_string(),
            format!(
                "certificates {} and {} have keys of the same type, \
                 and only one certificate per key type can be served",
                p256.cert.display(),
                p384.cert.display()
            ),
        ]
    );
}

#[test_with::executable(openssl)]
#[test]
fn test_certificate_subject() {
    let pki = make_test_pki();
    let pem = std::fs::read(&pki.client_cert_path).unwrap();
    let subject = tls::Certificate::from_pem_bundle(&pem).unwrap()[0].subject();
    assert_eq!(subject, r#"CN="test-client""#);
}

#[test_with::executable(openssl)]
#[test]
fn test_certificate_subject_multiple_fields() {
    use std::process::Command;

    let tmpdir = tempfile::tempdir().unwrap();
    let d = tmpdir.path();
    let key_path = d.join("key.pem");
    let cert_path = d.join("cert.pem");
    #[rustfmt::skip]
    let openssl_args = [
        "req", "-x509", "-newkey", "rsa:2048", "-nodes",
        "-keyout", key_path.to_str().unwrap(),
        "-out",    cert_path.to_str().unwrap(),
        "-subj",   "/O=TestOrg/CN=multi-field",
        "-days",   "1",
    ];
    let out = Command::new("openssl").args(openssl_args).output().unwrap();
    assert!(out.status.success());

    let pem = std::fs::read(d.join("cert.pem")).unwrap();
    let subject = tls::Certificate::from_pem_bundle(&pem).unwrap()[0].subject();
    assert_eq!(subject, r#"O="TestOrg", CN="multi-field""#);
}

// --- ML-DSA with operator-supplied certificates ---

// rust-openssl creates ML-DSA keys only when built against OpenSSL 3.5
#[cfg(ossl350)]
mod ml_dsa_tests {
    use super::*;
    use openssl::hash::MessageDigest;
    use openssl::pkey::{Id, KeyType, PKey, Private};
    use openssl::x509::X509;
    use varlink_http_client::ServerTrust;

    /// A certificate and its key.
    struct Identity {
        cert: X509,
        key: PKey<Private>,
    }

    impl Identity {
        /// Returns a certificate for 127.0.0.1 with a fresh ML-DSA-65 key,
        /// signed by `issuer` or self-signed. Only a `ca` may issue others.
        fn ml_dsa(cn: &str, issuer: Option<&Identity>, ca: bool) -> Self {
            let mut seed = [0; 32];
            openssl::rand::rand_bytes(&mut seed).unwrap();
            let key = PKey::private_key_from_seed(None, KeyType::ML_DSA_65, None, &seed).unwrap();
            Self::new(cn, key, issuer, ca)
        }

        /// Like [`Identity::ml_dsa`], self-signed with a P-384 key.
        fn p384(cn: &str) -> Self {
            let group =
                openssl::ec::EcGroup::from_curve_name(openssl::nid::Nid::SECP384R1).unwrap();
            let key = PKey::from_ec_key(openssl::ec::EcKey::generate(&group).unwrap()).unwrap();
            Self::new(cn, key, None, false)
        }

        /// Like [`Identity::ml_dsa`], with `key`.
        fn new(cn: &str, key: PKey<Private>, issuer: Option<&Identity>, ca: bool) -> Self {
            use openssl::asn1::Asn1Time;
            use openssl::x509::extension::{BasicConstraints, SubjectAlternativeName};

            let mut name = openssl::x509::X509NameBuilder::new().unwrap();
            name.append_entry_by_nid(openssl::nid::Nid::COMMONNAME, cn)
                .unwrap();
            let name = name.build();
            let mut b = X509::builder().unwrap();
            b.set_version(2).unwrap();
            b.set_subject_name(&name).unwrap();
            b.set_issuer_name(issuer.map_or(&*name, |i| i.cert.subject_name()))
                .unwrap();
            b.set_pubkey(&key).unwrap();
            b.set_not_before(&Asn1Time::days_from_now(0).unwrap())
                .unwrap();
            b.set_not_after(&Asn1Time::days_from_now(1).unwrap())
                .unwrap();
            if ca {
                let constraints = BasicConstraints::new().critical().ca().build().unwrap();
                b.append_extension(constraints).unwrap();
            } else {
                let san = SubjectAlternativeName::new()
                    .ip("127.0.0.1")
                    .build(&b.x509v3_context(issuer.map(|i| &*i.cert), None))
                    .unwrap();
                b.append_extension(san).unwrap();
            }
            let signer = issuer.map_or(&key, |i| &i.key);
            // ML-DSA signs the certificate itself, without a digest
            let digest = if signer.id() == Id::EC {
                MessageDigest::sha384()
            } else {
                MessageDigest::null()
            };
            b.sign(signer, digest).unwrap();
            Self {
                cert: b.build(),
                key,
            }
        }

        /// Writes the certificate and key to `dir` as `<name>.pem` and
        /// `<name>-key.pem`.
        fn write(&self, dir: &std::path::Path, name: &str) -> tls::ServerCert {
            let pair = tls::ServerCert {
                cert: dir.join(format!("{name}.pem")),
                key: dir.join(format!("{name}-key.pem")),
            };
            std::fs::write(&pair.cert, self.cert.to_pem().unwrap()).unwrap();
            std::fs::write(&pair.key, self.key.private_key_to_pem_pkcs8().unwrap()).unwrap();
            pair
        }

        /// Returns the key's pin as varlink-httpd prints it, computed
        /// without `tls::Certificate`.
        fn pin(&self) -> String {
            let spki = self.cert.public_key().unwrap().public_key_to_der().unwrap();
            let digest = openssl::hash::hash(MessageDigest::sha256(), &spki).unwrap();
            format!("sha256//{}", data_encoding::BASE64.encode(&digest))
        }
    }

    /// Connects to the stub service behind `server` with `client`.
    async fn connect(
        client: varlink_http_client::Client,
        server: &TestServer<std::net::SocketAddr>,
    ) -> anyhow::Result<()> {
        let url = format!("https://{}/ws/services/io.test.Stub", server.addr);
        client.connect(&url).await?;
        Ok(())
    }

    #[tokio::test]
    async fn test_mtls_accepts_an_ml_dsa_client_certificate_from_an_ml_dsa_ca() {
        let dir = tempfile::tempdir().unwrap();
        let ca = Identity::ml_dsa("ca", None, true);
        let ca_path = ca.write(dir.path(), "ca").cert;
        let server_cert = Identity::ml_dsa("server", Some(&ca), false).write(dir.path(), "server");
        let client = Identity::ml_dsa("client", Some(&ca), false).write(dir.path(), "client");
        let other_ca = Identity::ml_dsa("other-ca", None, true);
        let stranger = Identity::ml_dsa("stranger", Some(&other_ca), false);
        let stranger = stranger.write(dir.path(), "stranger");

        let stub = run_stub_varlink_socket(true);
        let tls = load_tls_config(&[server_cert], Some(ca_path.to_str().unwrap()), true).unwrap();
        let server = run_test_tls_server(stub.path.to_str().unwrap(), tls).await;
        let client_with = |pair: &tls::ServerCert| {
            varlink_http_client::Client::builder()
                .trust(ServerTrust::Ca(ca_path.clone()))
                .client_cert(&pair.cert, &pair.key)
                .build()
                .unwrap()
        };

        connect(client_with(&client), &server)
            .await
            .expect("a client certificate the ML-DSA CA issued must be accepted");
        assert!(
            connect(client_with(&stranger), &server).await.is_err(),
            "a client certificate another ML-DSA CA issued must be refused"
        );
    }

    #[tokio::test]
    async fn test_client_pins_an_operator_supplied_ml_dsa_certificate() {
        let dir = tempfile::tempdir().unwrap();
        let ml_dsa = Identity::ml_dsa("server", None, false);
        let p384 = Identity::p384("server");
        let certs = [
            ml_dsa.write(dir.path(), "server-mldsa"),
            p384.write(dir.path(), "server-p384"),
        ];

        let stub = run_stub_varlink_socket(true);
        let tls = load_tls_config(&certs, None, false).unwrap();
        let server = run_test_tls_server(stub.path.to_str().unwrap(), tls).await;
        let pinning = |pin: String| {
            varlink_http_client::Client::builder()
                .trust(ServerTrust::Pin(pin))
                .build()
                .unwrap()
        };

        connect(pinning(ml_dsa.pin()), &server)
            .await
            .expect("the pin of the ML-DSA certificate must be accepted");
        // a client that can verify ML-DSA is shown the ML-DSA certificate
        let err = connect(pinning(p384.pin()), &server)
            .await
            .expect_err("the pin of the P-384 certificate must be refused");
        assert!(
            format!("{err:#}").contains("does not match the pinned one"),
            "unexpected error: {err:#}"
        );
    }
}

// --- bind address parsing tests ---

#[test]
fn test_default_bind_insecure_is_localhost_only() {
    let (bind, note) = crate::default_bind(true);
    assert_eq!(bind, format!("127.0.0.1:{DEFAULT_PORT}"));
    let note = note.expect("--insecure should explain the narrowed default");
    assert!(note.contains("--bind="), "note: {note}");
}

#[test]
fn test_default_bind_authenticated_is_wildcard() {
    let (bind, note) = crate::default_bind(false);
    assert_eq!(bind, format!("0.0.0.0:{DEFAULT_PORT}"));
    assert_eq!(note, None);
}

#[test]
fn test_bind_addr_parse_port_only() {
    // "vsock::2000" -> CID_ANY, port 2000
    let bind: BindAddr = "vsock::2000".parse().unwrap();
    match bind {
        BindAddr::Vsock { cid, port } => {
            assert_eq!(cid, vsock::VMADDR_CID_ANY);
            assert_eq!(port, 2000);
        }
        BindAddr::Tcp(_) => panic!("expected Vsock"),
    }
}

#[test]
fn test_bind_addr_parse_cid_and_port() {
    // "vsock:5:3333" -> CID 5, port 3333
    let bind: BindAddr = "vsock:5:3333".parse().unwrap();
    match bind {
        BindAddr::Vsock { cid, port } => {
            assert_eq!(cid, 5);
            assert_eq!(port, 3333);
        }
        BindAddr::Tcp(_) => panic!("expected Vsock"),
    }
}

#[test]
fn test_bind_addr_parse_tcp() {
    let bind: BindAddr = "0.0.0.0:1031".parse().unwrap();
    match bind {
        BindAddr::Tcp(addr) => assert_eq!(addr, "0.0.0.0:1031"),
        BindAddr::Vsock { .. } => panic!("expected Tcp"),
    }
}

#[test]
fn test_bind_addr_parse_tcp_host_starting_with_vsock() {
    for input in ["vsock-gw.example.com:1031", "vsockhost:1031", "vsock"] {
        let bind: BindAddr = input.parse().unwrap();
        match bind {
            BindAddr::Tcp(addr) => assert_eq!(addr, input),
            BindAddr::Vsock { .. } => panic!("expected Tcp for {input}"),
        }
    }
}

#[test]
fn test_bind_addr_parse_errors() {
    assert!("vsock::notaport".parse::<BindAddr>().is_err());
    assert!("vsock:abc:1031".parse::<BindAddr>().is_err());
    // the port is not optional, like in systemd's ListenStream=
    assert!("vsock:".parse::<BindAddr>().is_err());
    assert!("vsock:1031".parse::<BindAddr>().is_err());
}

// --- vsock integration tests ---

/// Check if vsock loopback (CID 1) is functional.
/// Returns false if the `vsock_loopback` module is not loaded.
fn vsock_loopback_available() -> bool {
    use std::io::Read;

    let Ok(listener) = vsock::VsockListener::bind_with_cid_port(vsock::VMADDR_CID_ANY, 0) else {
        return false;
    };
    let port = match listener.local_addr() {
        Ok(a) => a.port(),
        Err(_) => return false,
    };

    // Spawn a thread to accept one connection so we can test connect
    let handle = std::thread::spawn(move || {
        listener
            .set_nonblocking(false)
            .expect("set_nonblocking failed");
        if let Ok((mut conn, _)) = listener.accept() {
            let mut buf = [0u8; 1];
            let _ = conn.read(&mut buf);
        }
    });

    let ok = vsock::VsockStream::connect_with_cid_port(1, port).is_ok();
    // Clean up: connect success wakes the accept, connect failure means thread is stuck
    // on accept -- drop the listener (which is moved into the thread) to unblock it
    let _ = handle.join();
    ok
}

fn run_test_vsock_server(varlink_sockets_path: &str) -> TestServer<u32> {
    // Use port 0 to get an ephemeral port
    let listener = VsockListener::bind(tokio_vsock::VsockAddr::new(vsock::VMADDR_CID_ANY, 0))
        .expect("vsock bind failed");
    let addr = listener.local_addr().expect("local_addr failed").port();

    let varlink_sockets_path = varlink_sockets_path.to_string();
    let handle = tokio::spawn(async move {
        start_server(
            Transport::Vsock(listener),
            None,
            varlink_sockets_at(&varlink_sockets_path),
            Vec::new(),
            HEADER_READ_TIMEOUT,
        )
        .await
        .expect("vsock server failed");
    });

    TestServer { handle, addr }
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_vsock_health_endpoint() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    if !vsock_loopback_available() {
        eprintln!("SKIP: vsock loopback not available (vsock_loopback module not loaded?)");
        return;
    }

    let server = run_test_vsock_server("/run/systemd");
    // Connect over vsock loopback (CID 1) and do a raw HTTP GET /health
    let mut stream = tokio_vsock::VsockStream::connect(tokio_vsock::VsockAddr::new(1, server.addr))
        .await
        .expect("vsock connect failed");

    stream
        .write_all(b"GET /health HTTP/1.1\r\nHost: vsock\r\n\r\n")
        .await
        .expect("write failed");
    let mut buf = vec![0u8; 1024];
    let n = stream.read(&mut buf).await.expect("read failed");
    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(
        response.starts_with("HTTP/1.1 200"),
        "expected 200 OK, got: {response}"
    );
}

#[test_with::executable(varlinkctl)]
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_varlinkctl_helper_vsock_hostname_describe() {
    if !vsock_loopback_available() {
        eprintln!("SKIP: vsock loopback not available (vsock_loopback module not loaded?)");
        return;
    }

    let server = run_test_vsock_server("/run/systemd");
    let bridge_url = format!("vsock://1:{}/ws/services/io.systemd.Hostname", server.addr);
    let output = run_varlinkctl_call(
        &bridge_url,
        "io.systemd.Hostname.Describe",
        "{}",
        false,
        &[],
    )
    .await;
    assert_describe_reply(&output);
}

// --- unused credential reporting tests ---

/// The warning verbatim, so every assertion below reads like the line a user
/// finds in the journal.
fn unread_warning(
    creds_dir: &std::path::Path,
    insecure: bool,
    require_mtls: bool,
    auth: &[AuthMechanism],
    authorized_keys: Option<&str>,
) -> Option<String> {
    let cli = cli_looking_up_credentials(insecure, require_mtls, auth, authorized_keys);
    crate::unread_credentials_warning(&creds(creds_dir), &cli)
}

/// `creds_dir_with_everything()` writes ssh credentials too, so a configuration
/// that doesn't select ssh auth trails them behind whatever else went unread.
#[cfg(feature = "sshauth")]
const AND_SSH_KEYS: &str = "; ssh.authorized_keys.root (pass --auth=ssh to use them)\
     ; varlink-httpd.ssh.authorized-keys.example (pass --auth=ssh to use them)";
#[cfg(not(feature = "sshauth"))]
const AND_SSH_KEYS: &str = "";

/// The configuration these tests vary: no path spelled out on the command
/// line, so every credential is looked up.
fn cli_looking_up_credentials(
    insecure: bool,
    require_mtls: bool,
    auth: &[AuthMechanism],
    authorized_keys: Option<&str>,
) -> crate::BridgeCli {
    crate::BridgeCli {
        binds: Vec::new(),
        varlink_sockets_path: String::new(),
        certs: Vec::new(),
        trust: None,
        require_mtls,
        authorized_keys: authorized_keys.map(std::path::PathBuf::from),
        api_keys: None,
        auth: auth.to_vec(),
        insecure,
        relay: None,
        instance: None,
    }
}

/// Every credential the daemon knows how to read, so each test only has to say
/// which of them it expects to be ignored.
fn creds_dir_with_everything() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "varlink-httpd.tls.certificate.example",
        "varlink-httpd.tls.key.example",
        "trust",
        "ssh.authorized_keys.root",
        "varlink-httpd.ssh.authorized-keys.example",
    ] {
        std::fs::write(dir.path().join(name), b"").unwrap();
    }
    dir
}

#[test]
fn test_unread_credentials_none_when_all_are_used() {
    let dir = creds_dir_with_everything();
    let auth = [
        #[cfg(feature = "sshauth")]
        AuthMechanism::Ssh,
        #[cfg(not(feature = "sshauth"))]
        AuthMechanism::None,
    ];
    assert_eq!(unread_warning(dir.path(), false, true, &auth, None), None);
}

#[test]
fn test_unread_credentials_reports_trust_without_mtls() {
    let dir = creds_dir_with_everything();
    assert_eq!(
        unread_warning(dir.path(), false, false, &[AuthMechanism::None], None),
        Some(format!(
            "credential(s) present but unused by this configuration: \
             trust (pass --require-mtls to enable mTLS){AND_SSH_KEYS}"
        ))
    );
}

/// An explicit path replaces credential lookup instead of adding to it, so the
/// credential goes unread even though mTLS does read one.
#[test]
fn test_unread_credentials_reports_tls_material_hidden_by_explicit_paths() {
    let dir = creds_dir_with_everything();
    let cli = crate::BridgeCli {
        certs: vec![tls::ServerCert {
            cert: "/etc/ssl/server.pem".into(),
            key: "/etc/ssl/server.key".into(),
        }],
        trust: Some("/etc/ssl/ca.pem".to_string()),
        ..cli_looking_up_credentials(false, true, &[AuthMechanism::None], None)
    };
    assert_eq!(
        crate::unread_credentials_warning(&creds(&dir), &cli),
        Some(format!(
            "credential(s) present but unused by this configuration: \
             varlink-httpd.tls.certificate.example (an explicit path takes priority)\
             ; varlink-httpd.tls.key.example (an explicit path takes priority)\
             ; trust (an explicit path takes priority){AND_SSH_KEYS}"
        ))
    );
}

#[test]
fn test_cli_relay_error_does_not_repeat_the_url() {
    // the whole message, so that no error starts to repeat the URL
    for (url, expected) in [
        (
            "ws://user:secret@relay.example",
            "parsing --relay: URL must not contain credentials",
        ),
        (
            "ftp://relay.example/secret",
            "parsing --relay: unsupported URL scheme ftp",
        ),
        (
            "ws://relay.example:secret",
            "parsing --relay: invalid port in URL",
        ),
    ] {
        let parser = lexopt::Parser::from_args(["--auth=none", &format!("--relay={url}")]);
        let err = format!("{:#}", crate::parse_cli(parser).unwrap_err());
        assert_eq!(err, expected, "{url}");
    }
}

#[test]
fn test_cli_pairs_repeated_cert_and_key_flags_in_order() {
    let parser = lexopt::Parser::from_args([
        "--auth=none",
        "--require-mtls",
        "--cert=mldsa.pem",
        "--cert=ecdsa.pem",
        "--key=mldsa-key.pem",
        "--key=ecdsa-key.pem",
    ]);
    let Command::Bridge(cli) = crate::parse_cli(parser).unwrap() else {
        panic!("the flags must select the bridge");
    };
    assert_eq!(
        cli.certs,
        [
            tls::ServerCert {
                cert: "mldsa.pem".into(),
                key: "mldsa-key.pem".into(),
            },
            tls::ServerCert {
                cert: "ecdsa.pem".into(),
                key: "ecdsa-key.pem".into(),
            },
        ]
    );
}

/// --insecure never reads TLS material at all.
#[test]
fn test_unread_credentials_reports_tls_material_under_insecure() {
    let dir = creds_dir_with_everything();
    assert_eq!(
        unread_warning(dir.path(), true, false, &[AuthMechanism::None], None),
        Some(format!(
            "credential(s) present but unused by this configuration: \
             varlink-httpd.tls.certificate.example (--insecure serves plain HTTP)\
             ; varlink-httpd.tls.key.example (--insecure serves plain HTTP)\
             ; trust (--insecure serves plain HTTP){AND_SSH_KEYS}"
        ))
    );
}

#[cfg(feature = "sshauth")]
#[test]
fn test_unread_credentials_reports_ssh_keys_without_ssh_auth() {
    let dir = creds_dir_with_everything();
    assert_eq!(
        unread_warning(dir.path(), false, true, &[AuthMechanism::None], None).as_deref(),
        Some(
            "credential(s) present but unused by this configuration: \
             ssh.authorized_keys.root (pass --auth=ssh to use them)\
             ; varlink-httpd.ssh.authorized-keys.example (pass --auth=ssh to use them)"
        )
    );
}

/// An explicit path replaces credential discovery instead of adding to it, so
/// the credentials go unread even though ssh auth is on.
#[cfg(feature = "sshauth")]
#[test]
fn test_unread_credentials_reports_ssh_keys_hidden_by_explicit_path() {
    let dir = creds_dir_with_everything();
    let unread = unread_warning(
        dir.path(),
        false,
        true,
        &[AuthMechanism::Ssh],
        Some("/etc/varlink-httpd/authorized_keys"),
    );
    assert_eq!(
        unread.as_deref(),
        Some(
            "credential(s) present but unused by this configuration: \
             ssh.authorized_keys.root (--authorized-keys= replaces credential discovery)\
             ; varlink-httpd.ssh.authorized-keys.example \
             (--authorized-keys= replaces credential discovery)"
        )
    );
}

#[test]
fn test_unread_credentials_reports_api_keys_without_api_key_auth() {
    let dir = tempfile::tempdir().unwrap();
    for name in [
        "varlink-httpd.api-keys",
        "varlink-httpd.api-keys.provider-a",
    ] {
        std::fs::write(dir.path().join(name), "").unwrap();
    }
    assert_eq!(
        unread_warning(dir.path(), false, true, &[AuthMechanism::None], None).as_deref(),
        Some(
            "credential(s) present but unused by this configuration: \
             varlink-httpd.api-keys (pass --auth=api-key to use it)\
             ; varlink-httpd.api-keys.provider-a (pass --auth=api-key to use it)"
        )
    );
}

/// An explicit path replaces credential discovery instead of adding to it, so
/// the credentials go unread even though API key auth is on.
#[test]
fn test_unread_credentials_reports_api_keys_hidden_by_explicit_path() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("varlink-httpd.api-keys"), "").unwrap();
    let cli = crate::BridgeCli {
        api_keys: Some("/etc/varlink-httpd/api-keys".into()),
        ..cli_looking_up_credentials(false, true, &[AuthMechanism::ApiKey], None)
    };
    assert_eq!(
        crate::unread_credentials_warning(&creds(&dir), &cli).as_deref(),
        Some(
            "credential(s) present but unused by this configuration: \
             varlink-httpd.api-keys (an explicit path takes priority)"
        )
    );
}

#[test]
fn test_unread_credentials_ignores_absent_files() {
    let dir = tempfile::tempdir().unwrap();
    assert_eq!(
        unread_warning(dir.path(), true, false, &[AuthMechanism::None], None),
        None
    );
}

// --- credential imports in the shipped unit ---

/// A credential the code looks for but the unit does not import would sit in
/// the credstore and never reach the service, so the two lists must agree,
/// down to the `ImportCredential=` spelling of the globs.
#[test]
fn test_unit_imports_every_credential_the_service_reads() {
    let unit = include_str!("../../../data/varlink-httpd.service.in");
    // the names in $CREDENTIALS_DIRECTORY: `id:alias` imports as the alias,
    // and `prefix*:alias` replaces the prefix with the alias
    let imported: Vec<String> = unit
        .lines()
        .filter_map(|line| line.strip_prefix("ImportCredential="))
        .map(|value| match value.split_once(':') {
            None => value.to_string(),
            Some((id, alias)) if id.ends_with('*') => format!("{alias}*"),
            Some((_id, alias)) => alias.to_string(),
        })
        .collect();

    #[cfg(feature = "sshauth")]
    let ssh_credentials = crate::auth_ssh::SSH_AUTHORIZED_KEYS_CREDENTIALS;
    #[cfg(not(feature = "sshauth"))]
    let ssh_credentials: &[&str] = &[];
    let tls_credentials = [
        "trust",
        crate::NAMED_CERT_CREDENTIALS,
        crate::NAMED_KEY_CREDENTIALS,
    ];
    let looked_for = crate::auth_api_key::API_KEY_CREDENTIALS
        .iter()
        .chain(ssh_credentials)
        .chain(&tls_credentials)
        .copied();
    for pattern in looked_for {
        assert!(
            imported.iter().any(|name| name == pattern),
            "{pattern} is read by the service but not imported by the unit"
        );
    }
}

// --- --auth= mechanism selection tests ---

/// Every `build_authenticators()` case, with `/` never touched.
fn build_authenticators_in(
    auth: &[AuthMechanism],
    auth_none_allowed_because: Option<&AuthNoneAllowedBecause>,
    etc_root: &std::path::Path,
) -> anyhow::Result<Vec<Box<dyn Authenticator>>> {
    crate::build_authenticators(auth, auth_none_allowed_because, None, None, None, etc_root)
}

#[test]
fn test_parse_auth_rejects_unknown_mechanism() {
    let err = crate::parse_auth("nope").unwrap_err().to_string();
    assert!(err.contains("unknown --auth mechanism 'nope'"), "{err}");
}

#[test]
fn test_parse_auth_rejects_empty() {
    let err = crate::parse_auth(",,").unwrap_err().to_string();
    assert!(err.contains("needs at least one mechanism"), "{err}");
}

/// "none" means no mechanism, so pairing it with one is a contradiction.
#[cfg(feature = "sshauth")]
#[test]
fn test_parse_auth_rejects_none_combined_with_mechanism() {
    let err = crate::parse_auth("none,ssh").unwrap_err().to_string();
    assert!(err.contains("cannot be combined"), "{err}");
}

/// Without mTLS or --insecure nothing would authenticate the client, so
/// refuse to start rather than serve every request.
#[test]
fn test_build_authenticators_none_without_mtls_is_rejected() {
    let root = tempfile::tempdir().unwrap();
    let Err(err) = build_authenticators_in(&[AuthMechanism::None], None, root.path()) else {
        panic!("--auth=none without mTLS must not produce an authenticator");
    };
    assert!(err.to_string().contains("--auth=none needs mTLS"), "{err}");
}

#[test]
fn test_build_authenticators_none_with_mtls_accepts() {
    let root = tempfile::tempdir().unwrap();
    let auths = build_authenticators_in(
        &[AuthMechanism::None],
        Some(&AuthNoneAllowedBecause::Mtls),
        root.path(),
    )
    .unwrap();
    assert_eq!(auths.len(), 1);
    check_request(auths[0].as_ref(), "GET", "/health", None, None, None).unwrap();
}

#[test]
fn test_build_authenticators_none_for_single_socket_accepts() {
    let root = tempfile::tempdir().unwrap();
    let auths = build_authenticators_in(
        &[AuthMechanism::None],
        Some(&AuthNoneAllowedBecause::Socket(
            "/run/varlink/registry/a.b.C".into(),
        )),
        root.path(),
    )
    .unwrap();
    assert_eq!(auths.len(), 1);
    check_request(auths[0].as_ref(), "POST", "/call/a.b.C", None, None, None).unwrap();
}

#[test]
fn test_auth_none_allowed_because() {
    let none = [AuthMechanism::None];
    let tmp = tempfile::tempdir().unwrap();
    // the tempdir itself may sit behind a symlink (e.g. /tmp on some systems)
    let dir = std::fs::canonicalize(tmp.path()).unwrap().join("real");
    std::fs::create_dir(&dir).unwrap();
    let socket = dir.join("a.b.C");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let cli_for = |insecure: bool, require_mtls: bool, path: &std::path::Path| crate::BridgeCli {
        varlink_sockets_path: path.to_str().unwrap().to_string(),
        ..cli_looking_up_credentials(insecure, require_mtls, &none, None)
    };
    let allowed = |cli: &crate::BridgeCli| {
        let sockets = VarlinkSockets::from_path(&cli.varlink_sockets_path).ok()?;
        AuthNoneAllowedBecause::new(cli, &sockets)
    };

    assert!(matches!(
        allowed(&cli_for(true, false, &dir)),
        Some(AuthNoneAllowedBecause::Insecure)
    ));
    assert!(matches!(
        allowed(&cli_for(false, true, &dir)),
        Some(AuthNoneAllowedBecause::Mtls)
    ));
    assert!(allowed(&cli_for(false, false, &dir)).is_none());

    let Some(AuthNoneAllowedBecause::Socket(path)) = allowed(&cli_for(false, false, &socket))
    else {
        panic!("a single socket allows --auth=none");
    };
    assert_eq!(path, socket);

    let link_to_socket = dir.join("io.example.Link");
    std::os::unix::fs::symlink(&socket, &link_to_socket).unwrap();
    let link_to_dir = dir.parent().unwrap().join("link");
    std::os::unix::fs::symlink(&dir, &link_to_dir).unwrap();
    for refused in [
        link_to_socket,
        link_to_dir.join("a.b.C"),
        dir.join("../real/a.b.C"),
        std::path::PathBuf::from("a.b.C"),
    ] {
        assert!(
            allowed(&cli_for(false, false, &refused)).is_none(),
            "{} must not allow --auth=none",
            refused.display()
        );
    }
}

#[test]
fn test_build_authenticators_insecure_accepts() {
    let root = tempfile::tempdir().unwrap();
    let auths = build_authenticators_in(
        &[AuthMechanism::None],
        Some(&AuthNoneAllowedBecause::Insecure),
        root.path(),
    )
    .unwrap();
    assert_eq!(auths.len(), 1);
    check_request(auths[0].as_ref(), "GET", "/health", None, None, None).unwrap();
}

/// Selecting a mechanism must never fall back to open access, not even when
/// it has no keys to check against yet.
#[cfg(feature = "sshauth")]
#[test]
fn test_build_authenticators_ssh_without_keys_rejects() {
    let root = tempfile::tempdir().unwrap();
    let auths = build_authenticators_in(&[AuthMechanism::Ssh], None, root.path()).unwrap();
    assert_eq!(auths.len(), 1);
    assert!(check_request(auths[0].as_ref(), "GET", "/health", None, None, None).is_err());
}

#[test]
fn test_call_mode_from_params() {
    use crate::CallMode;

    fn params(more: Option<&str>) -> HashMap<String, String> {
        more.map_or_default(|v| HashMap::from([("more".to_string(), v.to_string())]))
    }

    fn oneway(oneway: &str, more: Option<&str>) -> HashMap<String, String> {
        let mut p = params(more);
        p.insert("oneway".to_string(), oneway.to_string());
        p
    }

    assert_eq!(
        CallMode::from_params(&params(None)).unwrap(),
        CallMode::Call
    );
    assert_eq!(
        CallMode::from_params(&params(Some("false"))).unwrap(),
        CallMode::Call
    );
    assert_eq!(
        CallMode::from_params(&params(Some("true"))).unwrap(),
        CallMode::More
    );
    assert!(CallMode::from_params(&params(Some("yes"))).is_err());
    assert!(CallMode::from_params(&params(Some(""))).is_err());
    assert!(CallMode::from_params(&params(Some("1"))).is_err());

    assert_eq!(
        CallMode::from_params(&oneway("true", None)).unwrap(),
        CallMode::Oneway
    );
    assert_eq!(
        CallMode::from_params(&oneway("false", Some("true"))).unwrap(),
        CallMode::More
    );
    assert!(CallMode::from_params(&oneway("true", Some("true"))).is_err());
    assert!(CallMode::from_params(&oneway("yes", None)).is_err());
}

// --- SSH key auth tests ---

#[cfg(feature = "sshauth")]
mod sshauth_tests {
    use super::*;
    use crate::create_ssh_authenticator;

    /// Create a fake rootdir with an `etc/varlink-httpd/authorized_keys` file.
    fn make_test_rootdir_with_keys(pubkeys: &[&str]) -> tempfile::TempDir {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("etc/varlink-httpd");
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = std::fs::File::create(dir.join("authorized_keys")).unwrap();
        for key in pubkeys {
            writeln!(f, "{key}").unwrap();
        }
        root
    }

    /// Generate an ed25519 key pair, returning (`pubkey_line`, `privkey_path`).
    fn generate_ed25519_keypair(dir: &std::path::Path) -> (String, std::path::PathBuf) {
        let key_path = dir.join("test_ed25519");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-t", "ed25519", "-f"])
            .arg(&key_path)
            .args(["-N", "", "-q"])
            .status()
            .expect("ssh-keygen failed to run");
        assert!(status.success(), "ssh-keygen failed");
        let pubkey_line = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();
        (pubkey_line, key_path)
    }

    /// Set up an SSH authenticator from a freshly generated ed25519 keypair.
    ///
    /// Returns the authenticator plus the path to the private key (for tests
    /// that also need to sign tokens).
    fn make_test_ssh_auth() -> (crate::auth_ssh::SshKeyAuthenticator, std::path::PathBuf) {
        let tmpdir = tempfile::tempdir().unwrap();
        let (pubkey_line, key_path) = generate_ed25519_keypair(tmpdir.path());
        let root = make_test_rootdir_with_keys(&[pubkey_line.trim()]);
        let auth = create_ssh_authenticator(None, None, root.path()).unwrap();
        // Leak both tempdirs so they live for the test duration.
        // (The keypair dir and the rootdir with authorized_keys.)
        std::mem::forget(tmpdir);
        std::mem::forget(root);
        (auth, key_path)
    }

    /// Build a [`sshauth::signer::TokenSigner`] from the private key at `key_path`,
    /// pre-configured with fingerprint and magic prefix matching the server.
    fn make_test_token_signer(key_path: &std::path::Path) -> sshauth::signer::TokenSigner {
        let privkey_pem = std::fs::read_to_string(key_path).unwrap();
        let privkey = ssh_key::PrivateKey::from_openssh(&privkey_pem).unwrap();
        let mut builder = sshauth::TokenSigner::using_private_key(privkey).unwrap();
        builder.include_fingerprint(true).magic_prefix(*b"vhbridge");
        builder.build().unwrap()
    }

    /// Returns the SHA-256 fingerprint of the public key next to `key_path`.
    fn fingerprint_of(key_path: &std::path::Path) -> ssh_key::Fingerprint {
        let pubkey = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();
        ssh_key::PublicKey::from_openssh(&pubkey)
            .unwrap()
            .fingerprint(ssh_key::HashAlg::Sha256)
    }

    fn make_auth_test_router(authenticators: Vec<Box<dyn Authenticator>>) -> Router {
        let tmpdir = tempfile::tempdir().unwrap();
        // Keep tmpdir so it lives for the test duration (but gets cleaned up eventually)
        let path = tmpdir.keep();
        create_router(
            VarlinkSockets::from_path(path.to_str().unwrap()).unwrap(),
            authenticators,
        )
    }

    #[test]
    fn test_ssh_auth_parse_authorized_keys_ed25519() {
        let (auth, _) = make_test_ssh_auth();
        assert_eq!(auth.key_count(), 1);
    }

    #[test]
    fn test_ssh_auth_parse_authorized_keys_rsa() {
        // Use ssh-keygen to generate an RSA key for the test
        let tmpdir = tempfile::tempdir().unwrap();
        let key_path = tmpdir.path().join("test_rsa");
        let status = std::process::Command::new("ssh-keygen")
            .args(["-t", "rsa", "-b", "2048", "-f"])
            .arg(&key_path)
            .args(["-N", "", "-q"])
            .status()
            .expect("ssh-keygen failed to run");
        assert!(status.success(), "ssh-keygen failed");

        let pub_key_content = std::fs::read_to_string(key_path.with_extension("pub")).unwrap();
        let root = make_test_rootdir_with_keys(&[pub_key_content.trim()]);
        let auth = create_ssh_authenticator(None, None, root.path()).unwrap();
        assert_eq!(
            auth.key_count(),
            0,
            "RSA-only authorized_keys should have 0 usable keys"
        );
    }

    #[test]
    fn test_ssh_auth_accepts_garbage() {
        let root = make_test_rootdir_with_keys(&["not-a-real-key line", "# comment"]);
        let auth = create_ssh_authenticator(None, None, root.path()).unwrap();
        assert_eq!(
            auth.key_count(),
            0,
            "garbage authorized_keys should have 0 usable keys"
        );
    }

    #[test]
    fn test_ssh_auth_drops_keys_when_file_removed() {
        let keydir_a = tempfile::tempdir().unwrap();
        let keydir_b = tempfile::tempdir().unwrap();
        let (pubkey_a, _) = generate_ed25519_keypair(keydir_a.path());
        let (pubkey_b, _) = generate_ed25519_keypair(keydir_b.path());

        let file_a = keydir_a.path().join("authorized_keys");
        let file_b = keydir_b.path().join("authorized_keys");
        std::fs::write(&file_a, pubkey_a.as_bytes()).unwrap();
        std::fs::write(&file_b, pubkey_b.as_bytes()).unwrap();

        let auth =
            crate::auth_ssh::SshKeyAuthenticator::new(vec![file_a.clone(), file_b.clone()], None)
                .unwrap();
        assert_eq!(auth.key_count(), 2);

        std::fs::remove_file(&file_b).unwrap();
        auth.reload_for_test();
        assert_eq!(
            auth.key_count(),
            1,
            "key from removed file should be dropped"
        );

        std::fs::remove_file(&file_a).unwrap();
        auth.reload_for_test();
        assert_eq!(
            auth.key_count(),
            0,
            "all keys should be dropped when every source is removed"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_expired_timestamp() {
        let (auth, key_path) = make_test_ssh_auth();
        let auth = auth.with_max_skew(0);
        let signer = make_test_token_signer(&key_path);

        let nonce = "test-nonce-expired12345";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap();

        // Wait for the token to become stale (max_skew is 0)
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;

        let header = format!("Bearer {}", token.encode());
        let result = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        );
        assert!(result.is_err(), "expired token should be rejected");
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_unknown_fingerprint() {
        // Key A: in authorized_keys
        let (auth, _) = make_test_ssh_auth();

        // Key B: NOT in authorized_keys; sign with this one
        let tmpdir_b = tempfile::tempdir().unwrap();
        let (_, key_path_b) = generate_ed25519_keypair(tmpdir_b.path());
        let signer = make_test_token_signer(&key_path_b);

        let nonce = "test-nonce-unknown-fp12345";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap();

        let header = format!("Bearer {}", token.encode());
        let result = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        );
        let err = format!("{:#}", result.unwrap_err());
        let fp_b = fingerprint_of(&key_path_b);
        assert!(
            err.contains(&format!("unknown key fingerprint {fp_b}")),
            "{err}"
        );
        assert!(
            !err.contains("token verification failed"),
            "rejected only after a signature check: {err}"
        );
    }

    /// Checks that the fingerprint only selects the key: a token naming the
    /// authorized key but signed by another one fails the signature check.
    #[tokio::test]
    async fn test_ssh_auth_rejects_a_token_naming_another_key() {
        let (auth, key_path_a) = make_test_ssh_auth();
        let tmpdir_b = tempfile::tempdir().unwrap();
        let (_, key_path_b) = generate_ed25519_keypair(tmpdir_b.path());
        let sha256_of = |key_path: &std::path::Path| fingerprint_of(key_path).sha256().unwrap();

        let nonce = "test-nonce-forged-fp123456";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let signer = make_test_token_signer(&key_path_b);
        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap().encode();

        // postcard layout of Token::V1 with no identity: variant, None,
        // Some, Sha256 variant, then the 32 fingerprint bytes
        let mut raw = data_encoding::BASE64URL_NOPAD
            .decode(token.as_bytes())
            .unwrap();
        assert_eq!(raw[..4], [0, 0, 1, 0], "token layout changed");
        assert_eq!(raw[4..36], sha256_of(&key_path_b), "token layout changed");
        raw[4..36].copy_from_slice(&sha256_of(&key_path_a));
        let forged = data_encoding::BASE64URL_NOPAD.encode(&raw);

        let header = format!("Bearer {forged}");
        let err = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        )
        .expect_err("a signature by another key must fail");
        let err = format!("{err:#}");
        assert!(err.contains("token verification failed"), "{err}");
        assert!(!err.contains("unknown key fingerprint"), "{err}");
    }

    /// Checks that a token naming no key is rejected before any signature
    /// check, even when the signing key is authorized.
    #[tokio::test]
    async fn test_ssh_auth_rejects_a_token_without_fingerprint() {
        let (auth, key_path) = make_test_ssh_auth();
        let privkey = std::fs::read_to_string(&key_path).unwrap();
        let privkey = ssh_key::PrivateKey::from_openssh(&privkey).unwrap();
        let mut builder = sshauth::TokenSigner::using_private_key(privkey).unwrap();
        // an identity instead of the fingerprint, the other way sshauth
        // lets a token name its key
        builder
            .identity_filename("id_ed25519")
            .magic_prefix(*b"vhbridge");
        let signer = builder.build().unwrap();

        let nonce = "test-nonce-no-fp-1234567890";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");
        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let header = format!("Bearer {}", tb.sign().await.unwrap().encode());

        let err = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        )
        .expect_err("a token without a fingerprint must be rejected");
        let err = format!("{err:#}");
        assert!(err.contains("token carries no key fingerprint"), "{err}");
        assert!(!err.contains("token verification failed"), "{err}");
    }

    #[tokio::test]
    async fn test_ssh_auth_verify_ed25519() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let nonce = "test-nonce-verify12345";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap();

        let header = format!("Bearer {}", token.encode());
        check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        )
        .expect("valid ed25519 token should pass");
    }

    #[tokio::test]
    async fn test_ssh_auth_accept_header_is_signed() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

        let sign = async |nonce: &str, accept: &str| {
            let mut tb = signer.sign_for();
            tb.action("method", "GET")
                .action("path", "/services")
                .action("accept", accept)
                .action("nonce", nonce)
                .action("tls-channel-binding", cb.as_str());
            format!("Bearer {}", tb.sign().await.unwrap().encode())
        };
        let check = |header: &str, nonce: &str, accept: Option<&str>| {
            let mut headers = axum::http::HeaderMap::new();
            headers.insert("authorization", header.parse().unwrap());
            headers.insert("x-auth-nonce", nonce.parse().unwrap());
            if let Some(a) = accept {
                headers.insert("accept", a.parse().unwrap());
            }
            auth.check_request(&AuthRequest {
                method: "GET",
                path: "/services",
                headers: &headers,
                tls_channel_binding: Some(&cb),
            })
        };

        let nonce = "accept-signed-match-1234";
        let header = sign(nonce, "application/json-seq").await;
        check(&header, nonce, Some("application/json-seq")).expect("matching Accept should pass");

        let nonce = "accept-signed-stripped-12";
        let header = sign(nonce, "application/json-seq").await;
        assert!(
            check(&header, nonce, None).is_err(),
            "a stripped Accept header must be rejected"
        );

        let nonce = "accept-signed-added-1234";
        let header = sign(nonce, "").await;
        assert!(
            check(&header, nonce, Some("application/json-seq")).is_err(),
            "an added Accept header must be rejected"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_without_tls() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let nonce = "no-tls-binding-test-1234";
        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", "");
        let token = tb.sign().await.unwrap();
        let header = format!("Bearer {}", token.encode());

        // a request without a channel binding can only come in over plain
        // HTTP, which --auth=ssh refuses at startup: fail closed
        let result = check_request(&auth, "GET", "/services", Some(&header), Some(nonce), None);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("SSH auth requires TLS"),
            "request without TLS binding must be rejected"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_without_header() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let (auth, _) = make_test_ssh_auth();
        let app = make_auth_test_router(vec![Box::new(auth)]);
        let response = app
            .oneshot(Request::get("/services").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_invalid_token() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        init_test_logger();
        let (auth, _) = make_test_ssh_auth();
        let app = make_auth_test_router(vec![Box::new(auth)]);
        let response = app
            .oneshot(
                Request::get("/services")
                    .header("Authorization", "Bearer bogus-token")
                    .header(
                        varlink_http_bridge::sshauth_token::SSHAUTH_NONCE_HEADER,
                        "a-nonce-long-enough-1234",
                    )
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!({"error": "authentication failed"}));
        assert!(
            TEST_LOG_MESSAGES
                .lock()
                .unwrap()
                .iter()
                .any(|m| m.starts_with("[DEBUG] auth: rejected GET /services: invalid token")),
            "the reason must be logged"
        );
    }

    struct RejectingAuthenticator(&'static str);
    impl Authenticator for RejectingAuthenticator {
        fn check_request(&self, _request: &AuthRequest) -> anyhow::Result<()> {
            anyhow::bail!("{}", self.0)
        }
    }

    /// Checks that the body tells the caller nothing about the
    /// mechanisms and that their errors are logged.
    #[tokio::test]
    async fn test_all_auth_rejected_logs_the_errors_and_answers_generically() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        init_test_logger();
        let app = make_auth_test_router(vec![
            Box::new(RejectingAuthenticator("error1")),
            Box::new(RejectingAuthenticator("error2")),
        ]);
        let response = app
            .oneshot(
                Request::get("/services")
                    .header("Authorization", "Bearer dummy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        let body = axum::body::to_bytes(response.into_body(), 4096)
            .await
            .unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json, serde_json::json!({"error": "authentication failed"}));
        assert!(
            TEST_LOG_MESSAGES
                .lock()
                .unwrap()
                .iter()
                .any(|m| m == "[DEBUG] auth: rejected GET /services: error1; error2"),
            "the mechanism errors must be logged"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_health_always_open() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let (auth, _) = make_test_ssh_auth();
        let app = make_auth_test_router(vec![Box::new(auth)]);
        let response = app
            .oneshot(Request::get("/health").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_no_authenticators_rejects_all() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        // An empty authenticator list must fail closed: open access is
        // only allowed when an explicit AllowAllAuthenticator is pushed.
        let app = make_auth_test_router(Vec::new());
        let response = app
            .oneshot(Request::get("/services").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_allow_all_authenticator_passes_unauthed_requests() {
        use axum::body::Body;
        use axum::http::Request;
        use tower::ServiceExt;

        let app = make_auth_test_router(vec![Box::new(crate::AllowAllAuthenticator {
            reason: "test",
        })]);
        // Request has no Authorization header at all - must still be allowed
        // through the auth middleware to the (empty) /services handler.
        let response = app
            .oneshot(Request::get("/services").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_replayed_nonce() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let nonce = "replay-me12345678";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap();
        let header = format!("Bearer {}", token.encode());

        // First use should succeed
        check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        )
        .expect("first use of nonce should pass");

        // Replay with the same nonce should fail
        let result = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        );
        assert!(result.is_err(), "replayed nonce should be rejected");
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("nonce already used"),
            "error should mention nonce replay"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_rejects_missing_nonce() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "");
        let token = tb.sign().await.unwrap();
        let header = format!("Bearer {}", token.encode());

        // Without a nonce, the request should be rejected
        let result = check_request(&auth, "GET", "/services", Some(&header), None, None);
        assert!(result.is_err(), "request without nonce should be rejected");
        assert!(result.unwrap_err().to_string().contains("missing nonce"));
    }

    #[tokio::test]
    async fn test_ssh_auth_channel_binding_mismatch_rejected() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let nonce = "cb-mismatch-test12345";
        let cb_signer = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let cb_verifier = TlsChannelBinding::new("BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=");

        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb_signer);
        let token = tb.sign().await.unwrap();

        let header = format!("Bearer {}", token.encode());
        let result = check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb_verifier),
        );
        assert!(
            result.is_err(),
            "mismatched channel binding should be rejected (relay attack)"
        );
    }

    #[tokio::test]
    async fn test_ssh_auth_channel_binding_match_accepted() {
        let (auth, key_path) = make_test_ssh_auth();
        let signer = make_test_token_signer(&key_path);

        let nonce = "cb-match-test-123456";
        let cb = TlsChannelBinding::new("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=");

        let mut tb = signer.sign_for();
        tb.action("method", "GET")
            .action("path", "/services")
            .action("accept", "")
            .action("nonce", nonce)
            .action("tls-channel-binding", cb.as_str());
        let token = tb.sign().await.unwrap();

        let header = format!("Bearer {}", token.encode());
        check_request(
            &auth,
            "GET",
            "/services",
            Some(&header),
            Some(nonce),
            Some(&cb),
        )
        .expect("matching channel binding should pass");
    }

    #[test]
    fn test_ssh_auth_credential_discovery() {
        use std::io::Write;

        // Generate two ed25519 key pairs (A with 1 key, B with 2 keys)
        let keygen_dir = tempfile::tempdir().unwrap();
        let (pubkey_a, _) = generate_ed25519_keypair(keygen_dir.path());

        let keygen_dir_b1 = tempfile::tempdir().unwrap();
        let (pubkey_b1, _) = generate_ed25519_keypair(keygen_dir_b1.path());
        let keygen_dir_b2 = tempfile::tempdir().unwrap();
        let (pubkey_b2, _) = generate_ed25519_keypair(keygen_dir_b2.path());

        // 1. Empty rootdir + no creds_dir → authenticator with 0 keys (waiting for files)
        let empty_root = tempfile::tempdir().unwrap();
        let auth = create_ssh_authenticator(None, None, empty_root.path()).unwrap();
        assert_eq!(auth.key_count(), 0, "empty rootdir should yield 0 keys");

        // 2. rootdir/etc/varlink-httpd/authorized_keys exists → found
        let root = make_test_rootdir_with_keys(&[pubkey_a.trim()]);
        let auth = create_ssh_authenticator(None, None, root.path()).unwrap();
        assert_eq!(auth.key_count(), 1, "should find key from /etc path");

        // 3. $CREDENTIALS_DIRECTORY/ssh.authorized_keys.root exists → found
        let creds_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            creds_dir.path().join("ssh.authorized_keys.root"),
            pubkey_a.as_bytes(),
        )
        .unwrap();
        let auth =
            create_ssh_authenticator(None, Some(creds(&creds_dir)), empty_root.path()).unwrap();
        assert_eq!(auth.key_count(), 1, "should find key from creds_dir");

        // 4. Both /etc and $CREDENTIALS_DIRECTORY exist → keys are merged
        let root_both = tempfile::tempdir().unwrap();
        let etc_dir = root_both.path().join("etc/varlink-httpd");
        std::fs::create_dir_all(&etc_dir).unwrap();
        std::fs::write(etc_dir.join("authorized_keys"), pubkey_a.as_bytes()).unwrap();
        let creds_dir_b = tempfile::tempdir().unwrap();
        let mut creds_file =
            std::fs::File::create(creds_dir_b.path().join("ssh.authorized_keys.root")).unwrap();
        writeln!(creds_file, "{}", pubkey_b1.trim()).unwrap();
        writeln!(creds_file, "{}", pubkey_b2.trim()).unwrap();
        drop(creds_file);
        let auth =
            create_ssh_authenticator(None, Some(creds(&creds_dir_b)), root_both.path()).unwrap();
        assert_eq!(
            auth.key_count(),
            3,
            "/etc (1 key) + creds_dir (2 keys) should be merged"
        );

        // 5b. ssh.ephemeral-authorized_keys-all is used when .root is absent (creds_dir)
        let creds_dir_all = tempfile::tempdir().unwrap();
        std::fs::write(
            creds_dir_all
                .path()
                .join("ssh.ephemeral-authorized_keys-all"),
            pubkey_a.as_bytes(),
        )
        .unwrap();
        let auth =
            create_ssh_authenticator(None, Some(creds(&creds_dir_all)), empty_root.path()).unwrap();
        assert_eq!(auth.key_count(), 1, "should find key from .all credential");

        // 5c. Both .root and .all credentials exist → keys are merged
        let creds_dir_both = tempfile::tempdir().unwrap();
        std::fs::write(
            creds_dir_both.path().join("ssh.authorized_keys.root"),
            pubkey_a.as_bytes(),
        )
        .unwrap();
        let mut all_file = std::fs::File::create(
            creds_dir_both
                .path()
                .join("ssh.ephemeral-authorized_keys-all"),
        )
        .unwrap();
        writeln!(all_file, "{}", pubkey_b1.trim()).unwrap();
        writeln!(all_file, "{}", pubkey_b2.trim()).unwrap();
        drop(all_file);
        let auth = create_ssh_authenticator(None, Some(creds(&creds_dir_both)), empty_root.path())
            .unwrap();
        assert_eq!(
            auth.key_count(),
            3,
            ".root (1 key) + .all (2 keys) should be merged"
        );

        // 6. CLI path overrides everything (only CLI path is used)
        let cli_root = make_test_rootdir_with_keys(&[pubkey_a.trim()]);
        let cli_file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(cli_file.path(), format!("{}\n", pubkey_b1.trim())).unwrap();
        let auth = create_ssh_authenticator(
            Some(cli_file.path().to_path_buf()),
            Some(creds(&creds_dir)),
            cli_root.path(),
        )
        .unwrap();
        assert_eq!(
            auth.key_count(),
            1,
            "CLI path should be used exclusively, not /etc or credential"
        );
    }

    #[test]
    fn test_ssh_auth_multiple_authorized_keys_credentials() {
        let keygen_dir_a = tempfile::tempdir().unwrap();
        let (pubkey_a, _) = generate_ed25519_keypair(keygen_dir_a.path());
        let keygen_dir_b1 = tempfile::tempdir().unwrap();
        let (pubkey_b1, _) = generate_ed25519_keypair(keygen_dir_b1.path());
        let keygen_dir_b2 = tempfile::tempdir().unwrap();
        let (pubkey_b2, _) = generate_ed25519_keypair(keygen_dir_b2.path());
        let empty_root = tempfile::tempdir().unwrap();

        // Credentials and the well-known names are merged into a list.
        // The order is stable.
        let creds_dir_multi = tempfile::tempdir().unwrap();
        std::fs::write(
            creds_dir_multi.path().join("ssh.authorized_keys.root"),
            pubkey_a.as_bytes(),
        )
        .unwrap();
        std::fs::write(
            creds_dir_multi
                .path()
                .join("varlink-httpd.ssh.authorized-keys.nodeconfig"),
            format!("{}\n", pubkey_b1.trim()),
        )
        .unwrap();
        std::fs::write(
            creds_dir_multi
                .path()
                .join("varlink-httpd.ssh.authorized-keys.local"),
            format!("{}\n", pubkey_b2.trim()),
        )
        .unwrap();
        // An unrelated credential in the same directory must not be read.
        std::fs::write(
            creds_dir_multi.path().join("varlink-httpd.tls.certificate"),
            b"not a key",
        )
        .unwrap();
        let auth = create_ssh_authenticator(None, Some(creds(&creds_dir_multi)), empty_root.path())
            .unwrap();
        assert_eq!(
            auth.key_count(),
            3,
            ".root (1 key) + two per-provider credentials (1 key each) should be merged"
        );
    }

    #[test]
    fn test_ssh_auth_prefixed_credential_appears_after_start() {
        let keygen_dir_a = tempfile::tempdir().unwrap();
        let (pubkey_a, _) = generate_ed25519_keypair(keygen_dir_a.path());
        let keygen_dir_b = tempfile::tempdir().unwrap();
        let (pubkey_b, _) = generate_ed25519_keypair(keygen_dir_b.path());
        let empty_root = tempfile::tempdir().unwrap();

        let creds_dir = tempfile::tempdir().unwrap();
        std::fs::write(
            creds_dir
                .path()
                .join("varlink-httpd.ssh.authorized-keys.first"),
            pubkey_a.as_bytes(),
        )
        .unwrap();
        let auth =
            create_ssh_authenticator(None, Some(creds(&creds_dir)), empty_root.path()).unwrap();
        assert_eq!(auth.key_count(), 1);

        // A prefixed credential appearing later (RefreshOnReload= swaps in a
        // new tree on `systemctl reload`) is found by re-enumeration.
        let new_cred = creds_dir
            .path()
            .join("varlink-httpd.ssh.authorized-keys.second");
        std::fs::write(&new_cred, pubkey_b.as_bytes()).unwrap();
        auth.reload_for_test();
        assert_eq!(
            auth.key_count(),
            2,
            "new prefixed credential should be re-enumerated"
        );

        std::fs::remove_file(&new_cred).unwrap();
        auth.reload_for_test();
        assert_eq!(
            auth.key_count(),
            1,
            "removed prefixed credential should be dropped"
        );
    }

    #[test]
    fn test_ssh_auth_unchanged_file_is_not_reparsed() {
        let keygen_dir_a = tempfile::tempdir().unwrap();
        let (pubkey_a, _) = generate_ed25519_keypair(keygen_dir_a.path());
        let keygen_dir_b = tempfile::tempdir().unwrap();
        let (pubkey_b, _) = generate_ed25519_keypair(keygen_dir_b.path());
        let empty_root = tempfile::tempdir().unwrap();

        let creds_dir = tempfile::tempdir().unwrap();
        let first = creds_dir
            .path()
            .join("varlink-httpd.ssh.authorized-keys.first");
        std::fs::write(&first, pubkey_a.as_bytes()).unwrap();
        let auth =
            create_ssh_authenticator(None, Some(creds(&creds_dir)), empty_root.path()).unwrap();
        assert_eq!(auth.key_count(), 1);

        // Empty the first file but restore its mtime: a reload triggered by
        // another file must keep using the cached keys for it.
        let mtime = std::fs::metadata(&first).unwrap().modified().unwrap();
        std::fs::write(&first, b"").unwrap();
        std::fs::File::options()
            .write(true)
            .open(&first)
            .unwrap()
            .set_modified(mtime)
            .unwrap();
        std::fs::write(
            creds_dir
                .path()
                .join("varlink-httpd.ssh.authorized-keys.second"),
            pubkey_b.as_bytes(),
        )
        .unwrap();
        auth.reload_for_test();
        assert_eq!(
            auth.key_count(),
            2,
            "unchanged file should keep its cached keys, new one should be added"
        );
    }

    #[test_with::executable(varlinkctl)]
    #[test_with::path(/run/systemd/io.systemd.Hostname)]
    #[tokio::test]
    async fn test_tls_ssh_e2e() {
        let pki = make_test_pki();
        let (auth, key_path) = make_test_ssh_auth();

        let tls = load_tls_config(&[pki.server_cert()], None, false).unwrap();

        let server = run_test_tls_server_with_auth("/run/systemd", tls, vec![Box::new(auth)]).await;
        let fake_xdg_home = tempfile::tempdir().unwrap();
        let tls_dir = fake_xdg_home.path().join("varlinkctl-http");
        std::fs::create_dir_all(&tls_dir).unwrap();
        std::fs::copy(&pki.ca_cert_path, tls_dir.join("server-ca-file")).unwrap();

        let bridge_url = format!(
            "https://localhost:{}/ws/services/io.systemd.Hostname",
            server.addr.port()
        );

        let output = run_varlinkctl_call(
            &bridge_url,
            "io.systemd.Hostname.Describe",
            "{}",
            false,
            &[
                ("XDG_CONFIG_HOME", fake_xdg_home.path()),
                ("VARLINK_SSH_KEY", key_path.as_path()),
            ],
        )
        .await;
        assert_describe_reply(&output);
    }
} // mod sshauth_tests

#[test]
fn service_interface_get_carries_the_idl_comments() {
    let iface: zlink::idl::Interface = "\
interface com.example.doc

# Says hello
method Hello() -> ()

# Streams events
# [Requires 'more' flag]
method Watch() -> (event: string)

method Undocumented() -> ()
"
    .try_into()
    .expect("failed to parse IDL");
    let methods: Vec<Value> = iface
        .methods()
        .map(|m| described(m.name(), openapi::method_description(m)))
        .collect();
    assert_eq!(
        methods,
        [
            json!({"name": "Hello", "description": "Says hello"}),
            // the more marker is a varlink convention, not documentation
            json!({"name": "Watch", "description": "Streams events"}),
            json!({"name": "Undocumented"}),
        ]
    );
}

// A varlink IDL that exercises all type features: methods with typed
// input/output, a struct typedef, an enum typedef, an error with
// parameters, arrays, dicts, optionals, and doc strings.
const TEST_IDL: &str = "\
# A test interface
interface com.example.test

# Status values
type Status (enabled: bool, tag: ?string)

# Priority levels
type Priority (low, medium, high)

# Item not found
error ItemNotFound (id: int)

# Get an item by id
method GetItem(
  # The item identifier
  id: int,
  options: ?object
) -> (
  name: string,
  score: float,
  status: Status,
  tags: []string,
  metadata: [string]int,
  mode: (on, off, auto)
)

# List all items
# [Supports 'more' flag]
method ListItems() -> (
  name: string,
  id: int
)

# Watch for item changes
# [Requires 'more' flag]
method WatchItems() -> (
  name: string,
  event: string
)

# Count items. Unlike WatchItems this does not use [Requires 'more' flag].
method CountItems() -> (count: int)
";

#[test]
#[allow(clippy::too_many_lines)]
fn test_idl_to_openapi() {
    let iface: zlink::idl::Interface = TEST_IDL.try_into().expect("failed to parse test IDL");
    let doc = openapi::idl_to_openapi(&service("com.example.test"), &iface);

    // top-level structure
    assert_eq!(doc["openapi"], "3.1.0");
    assert_eq!(doc["info"]["title"], "com.example.test");
    assert_eq!(doc["info"]["version"], "0.0.0");
    assert_eq!(doc["info"]["description"], "A test interface");

    // paths - one POST for GetItem
    let path = &doc["paths"]["/call/com.example.test/com.example.test.GetItem"];
    assert!(path.is_object(), "missing path for GetItem");
    let post = &path["post"];
    assert_eq!(post["operationId"], "com.example.test.GetItem");
    assert_eq!(post["description"], "Get an item by id");

    // request body schema
    let req_schema = &post["requestBody"]["content"]["application/json"]["schema"];
    assert_eq!(req_schema["type"], "object");
    assert_eq!(req_schema["properties"]["id"]["type"], "integer");
    assert_eq!(req_schema["properties"]["id"]["format"], "int64");
    assert_eq!(
        req_schema["properties"]["id"]["description"],
        "The item identifier"
    );
    // `?object` accepts null as well as an object
    assert_eq!(
        req_schema["properties"]["options"]["type"],
        json!(["object", "null"])
    );
    // "id" is required, "options" is optional
    let required: Vec<&str> = req_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(required.contains(&"id"));
    assert!(!required.contains(&"options"));

    // GetItem can be called oneway
    assert_eq!(
        post["parameters"],
        json!([{"$ref": "#/components/parameters/oneway"}])
    );
    assert!(
        post["responses"]["204"]["description"].is_string(),
        "GetItem should have a 204 response for oneway calls"
    );
    let oneway_param = &doc["components"]["parameters"]["oneway"];
    assert_eq!(oneway_param["in"], "query");
    assert_eq!(oneway_param["schema"]["type"], "boolean");

    // WatchItems requires 'more', so a oneway call could never do anything
    let watch = &doc["paths"]["/call/com.example.test/com.example.test.WatchItems"]["post"];
    assert_eq!(
        watch["parameters"],
        json!([{
            "name": "more",
            "in": "query",
            "required": true,
            "description": "Set to true to stream replies (varlink 'more' flag) as application/json-seq",
            "schema": {"type": "boolean"}
        }]),
        "WatchItems should advertise ?more= but not ?oneway="
    );
    assert!(
        watch["responses"].get("204").is_none(),
        "WatchItems should not have a 204 response"
    );

    // ListItems only supports 'more', a plain call works, so oneway does too
    let list = &doc["paths"]["/call/com.example.test/com.example.test.ListItems"]["post"];
    assert!(list["parameters"].is_array());
    assert!(list["responses"]["204"].is_object());

    // response schema: GetItem does NOT support 'more', so no json-seq
    let resp_content = &post["responses"]["200"]["content"];
    assert!(
        resp_content.get("application/json-seq").is_none(),
        "GetItem should not have json-seq response (no 'more' flag)"
    );
    let resp_schema = &resp_content["application/json"]["schema"];
    assert_eq!(resp_schema["properties"]["name"]["type"], "string");
    assert_eq!(resp_schema["properties"]["score"]["type"], "number");
    assert_eq!(
        resp_schema["properties"]["status"]["$ref"],
        "#/components/schemas/Status"
    );
    // array type
    assert_eq!(resp_schema["properties"]["tags"]["type"], "array");
    assert_eq!(resp_schema["properties"]["tags"]["items"]["type"], "string");
    // dict type
    assert_eq!(resp_schema["properties"]["metadata"]["type"], "object");
    assert_eq!(
        resp_schema["properties"]["metadata"]["additionalProperties"]["type"],
        "integer"
    );
    // inline enum type
    assert_eq!(resp_schema["properties"]["mode"]["type"], "string");
    assert_eq!(
        resp_schema["properties"]["mode"]["enum"],
        json!(["on", "off", "auto"])
    );

    // components/schemas - struct typedef
    let status_schema = &doc["components"]["schemas"]["Status"];
    assert_eq!(status_schema["type"], "object");
    assert_eq!(status_schema["description"], "Status values");
    assert_eq!(status_schema["properties"]["enabled"]["type"], "boolean");
    assert_eq!(
        status_schema["properties"]["tag"]["type"],
        json!(["string", "null"])
    );
    // "enabled" required, "tag" optional
    let status_required: Vec<&str> = status_schema["required"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert!(status_required.contains(&"enabled"));
    assert!(!status_required.contains(&"tag"));

    // components/schemas - enum typedef
    let priority_schema = &doc["components"]["schemas"]["Priority"];
    assert_eq!(priority_schema["type"], "string");
    assert_eq!(priority_schema["description"], "Priority levels");
    assert_eq!(priority_schema["enum"], json!(["low", "medium", "high"]));

    // components/schemas - error
    let error_schema = &doc["components"]["schemas"]["ItemNotFound"];
    assert_eq!(error_schema["type"], "object");
    assert_eq!(error_schema["description"], "Item not found");
    assert_eq!(error_schema["properties"]["id"]["type"], "integer");
    assert_eq!(error_schema["properties"]["id"]["format"], "int64");
}

#[test]
fn test_idl_to_openapi_more_flag() {
    let iface: zlink::idl::Interface = TEST_IDL.try_into().expect("failed to parse test IDL");
    let doc = openapi::idl_to_openapi(&service("com.example.test"), &iface);

    // ListItems supports 'more', should have both json and json-seq responses
    let list_path = &doc["paths"]["/call/com.example.test/com.example.test.ListItems"];
    assert!(list_path.is_object(), "missing path for ListItems");
    let list_post = &list_path["post"];
    assert_eq!(list_post["operationId"], "com.example.test.ListItems");
    // the marker line is stripped from the prose description
    assert_eq!(list_post["description"], "List all items");
    let list_resp = &list_post["responses"]["200"]["content"];
    assert!(
        list_resp["application/json"]["schema"].is_object(),
        "ListItems should have json response"
    );
    // the streaming note belongs on the Response Object; a Media Type Object
    // may not carry a description
    assert!(
        list_post["responses"]["200"]["description"]
            .as_str()
            .unwrap()
            .contains("RFC 7464"),
        "streaming response should document RFC 7464 on the response object"
    );
    for media_type in ["application/json", "application/json-seq"] {
        let keys: Vec<&String> = list_resp[media_type].as_object().unwrap().keys().collect();
        assert_eq!(
            keys,
            vec!["schema"],
            "{media_type} media type object must only carry 'schema'"
        );
    }
    assert_eq!(
        list_resp["application/json-seq"]["schema"], list_resp["application/json"]["schema"],
        "json-seq and json schemas should match"
    );

    // WatchItems uses [Requires 'more' flag], should have ONLY json-seq
    let watch_path = &doc["paths"]["/call/com.example.test/com.example.test.WatchItems"];
    assert!(watch_path.is_object(), "missing path for WatchItems");
    let watch_resp = &watch_path["post"]["responses"]["200"]["content"];
    assert!(
        watch_resp["application/json-seq"].is_object(),
        "WatchItems should have json-seq response ([Requires 'more' flag])"
    );
    assert!(
        watch_resp.get("application/json").is_none(),
        "WatchItems should NOT have plain json response ([Requires 'more' flag])"
    );

    // CountItems only mentions a marker in prose; that must not count
    // as a marker line
    let count_path = &doc["paths"]["/call/com.example.test/com.example.test.CountItems"];
    assert!(count_path.is_object(), "missing path for CountItems");
    let count_resp = &count_path["post"]["responses"]["200"]["content"];
    assert!(
        count_resp["application/json"]["schema"].is_object(),
        "CountItems should have json response (marker only mentioned in prose)"
    );
    assert!(
        count_resp.get("application/json-seq").is_none(),
        "CountItems should NOT have json-seq response (marker only mentioned in prose)"
    );
}

// Optional fields arrive as an explicit JSON null rather than a missing key,
// so every `?T` has to widen to accept null.
const NULLABLE_IDL: &str = "\
interface com.example.nullable

type Inner (a: int)

method Get() -> (
  plain: ?string,
  custom: ?Inner,
  choice: ?(on, off),
  anything: ?any,
  list: []?string,
  dict: [string]?int
)
";

#[test]
fn test_idl_to_openapi_nullable() {
    let iface: zlink::idl::Interface = NULLABLE_IDL.try_into().expect("failed to parse test IDL");
    let doc = openapi::idl_to_openapi(&service("com.example.nullable"), &iface);

    let props = &doc["paths"]["/call/com.example.nullable/com.example.nullable.Get"]["post"]["responses"]
        ["200"]["content"]["application/json"]["schema"]["properties"];

    // plain scalar widens its type
    assert_eq!(props["plain"]["type"], json!(["string", "null"]));

    // a $ref cannot carry a sibling type, so null becomes an alternative
    assert_eq!(
        props["custom"],
        json!({"anyOf": [{"$ref": "#/components/schemas/Inner"}, {"type": "null"}]})
    );

    // an enum has to list null as an allowed value too
    assert_eq!(props["choice"]["type"], json!(["string", "null"]));
    assert_eq!(props["choice"]["enum"], json!(["on", "off", null]));

    // `any` already accepts null
    assert_eq!(props["anything"], json!({}));

    // nullability inside containers is preserved
    assert_eq!(props["list"]["items"]["type"], json!(["string", "null"]));
    assert_eq!(
        props["dict"]["additionalProperties"]["type"],
        json!(["integer", "null"])
    );
}

// ?service= and its old name ?socket= belong to the other /call route; on the
// explicit-socket route they are rejected rather than silently ignored,
// whatever they point at.
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_call_service_rejects_query_param() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();

    for param in ["service", "socket"] {
        for socket in ["io.systemd.Login", "io.systemd.Hostname"] {
            let res = client
                .post(format!(
                    "http://{}/call/io.systemd.Hostname/io.systemd.Hostname.Describe?{param}={socket}",
                    server.addr,
                ))
                .json(&json!({}))
                .send()
                .await
                .expect("failed to post to test server");
            assert_eq!(res.status(), 400, "?{param}={socket} should be rejected");
        }
    }

    // without the query parameter the same call succeeds
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname/io.systemd.Hostname.Describe",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
}

#[test_with::path(/run/varlink/registry/io.systemd.Journal)]
#[tokio::test]
async fn test_integration_call_oneway() {
    let server = run_test_server("/run/varlink/registry").await;
    let client = Client::new();

    for url in [
        "/call/io.systemd.Journal.Synchronize?oneway=true",
        "/call/io.systemd.Journal/io.systemd.Journal.Synchronize?oneway=true",
    ] {
        let res = client
            .post(format!("http://{}{url}", server.addr))
            .json(&json!({"offline": false}))
            .send()
            .await
            .expect("failed to post to test server");
        assert_eq!(res.status(), 204, "{url}");
        assert!(res.headers().get("content-type").is_none(), "{url}");
        let body = res.bytes().await.expect("failed to read body");
        assert!(body.is_empty(), "{url}: expected empty body, got {body:?}");
    }

    // Ensure the varlink connection is still usable immediately after
    // oneway=true, i.e. that we are really not waiting for a reply in the
    // bridge.
    let res = client
        .post(format!(
            "http://{}/call/org.varlink.service.GetInfo?service=io.systemd.Journal",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
    let body: Value = res.json().await.expect("failed to parse body");
    assert!(
        body["interfaces"]
            .as_array()
            .is_some_and(|i| i.contains(&json!("io.systemd.Journal"))),
        "unexpected GetInfo reply: {body}"
    );
}

// rejected before anything reaches varlink, so any method will do
#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_call_oneway_rejects_more() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe?oneway=true&more=true",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 400);
    let body: Value = res.json().await.expect("failed to parse body");
    assert_eq!(
        body["error"],
        "?oneway=true cannot be combined with ?more=true"
    );
}

#[test_with::path(/run/systemd/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_call_oneway_invalid_value() {
    let server = run_test_server("/run/systemd").await;
    let client = Client::new();
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe?oneway=yes",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 400);
    let body: Value = res.json().await.expect("failed to parse body");
    assert_eq!(
        body["error"],
        "invalid value 'yes' for ?oneway=, expected true or false"
    );

    // an explicit false is a normal call
    let res = client
        .post(format!(
            "http://{}/call/io.systemd.Hostname.Describe?oneway=false",
            server.addr,
        ))
        .json(&json!({}))
        .send()
        .await
        .expect("failed to post to test server");
    assert_eq!(res.status(), 200);
}

#[test_with::path(/run/varlink/registry/io.systemd.Hostname)]
#[tokio::test]
async fn test_integration_openapi_no_more_flag() {
    let server = run_test_server("/run/varlink/registry").await;

    let res = fetch_openapi(server.addr, "io.systemd.Hostname", "io.systemd.Hostname").await;

    let describe = &res["paths"]["/call/io.systemd.Hostname/io.systemd.Hostname.Describe"]["post"];
    let content = &describe["responses"]["200"]["content"];
    assert!(
        content["application/json"]["schema"].is_object(),
        "Describe should have json response"
    );
    assert!(
        content.get("application/json-seq").is_none(),
        "Describe should NOT have json-seq response (no 'more' flag)"
    );
}

#[test_with::path(/run/varlink/registry/io.systemd.UserDatabase)]
#[tokio::test]
async fn test_integration_openapi_supports_more_flag() {
    let server = run_test_server("/run/varlink/registry").await;

    let res = fetch_openapi(
        server.addr,
        "io.systemd.UserDatabase",
        "io.systemd.UserDatabase",
    )
    .await;

    let get_user = &res["paths"]["/call/io.systemd.UserDatabase/io.systemd.UserDatabase.GetUserRecord"]
        ["post"];
    let content = &get_user["responses"]["200"]["content"];
    assert!(
        content["application/json"]["schema"].is_object(),
        "GetUserRecord should have json response (supports 'more')"
    );
    assert!(
        content["application/json-seq"].is_object(),
        "GetUserRecord should have json-seq response (supports 'more')"
    );
}

#[test_with::path(/run/varlink/registry/io.systemd.MachineImage)]
#[tokio::test]
async fn test_integration_openapi_requires_more_flag() {
    let server = run_test_server("/run/varlink/registry").await;

    let res = fetch_openapi(
        server.addr,
        "io.systemd.MachineImage",
        "io.systemd.MachineImage",
    )
    .await;

    let clean_pool =
        &res["paths"]["/call/io.systemd.MachineImage/io.systemd.MachineImage.CleanPool"]["post"];
    let content = &clean_pool["responses"]["200"]["content"];
    assert!(
        content["application/json-seq"].is_object(),
        "CleanPool should have json-seq response (requires 'more')"
    );
    assert!(
        content.get("application/json").is_none(),
        "CleanPool should NOT have json response (requires 'more')"
    );
}

/// A client that connects and then says nothing must not hold the
/// handshake task and its fd until its TCP dies.
#[test_with::executable(openssl)]
#[tokio::test]
async fn test_tls_handshake_timeout_drops_a_silent_client() {
    use axum::serve::Listener as _;
    use tokio::io::AsyncReadExt as _;

    let pki = make_test_pki();
    let mut tls = load_tls_config(&[pki.server_cert()], None, false).unwrap();
    tls.handshake_timeout = Duration::from_millis(100);

    let inner = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = inner.local_addr().unwrap();
    let mut listener = AsyncTlsListener::new(PlainListener { inner }, tls).unwrap();

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1];
    let read = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf))
        .await
        .expect("the connection must be dropped on a silent client");
    assert_eq!(read.unwrap(), 0);
    assert!(
        tokio::time::timeout(Duration::from_millis(100), listener.accept())
            .await
            .is_err(),
        "nothing must have been handed to axum"
    );
}

// --- API key auth tests ---

mod apikey_tests {
    use super::*;
    use crate::auth_api_key::{ApiKeyAuthenticator, append_api_key, create_api_key_authenticator};
    use axum::http::Request;
    use tower::ServiceExt;

    /// Create a fake rootdir with an `etc/varlink-httpd/api-keys` file.
    fn make_test_rootdir_with_api_key_lines(lines: &[&str]) -> tempfile::TempDir {
        use std::io::Write;
        let root = tempfile::tempdir().unwrap();
        let dir = root.path().join("etc/varlink-httpd");
        std::fs::create_dir_all(&dir).unwrap();
        let mut f = std::fs::File::create(dir.join("api-keys")).unwrap();
        for line in lines {
            writeln!(f, "{line}").unwrap();
        }
        root
    }

    /// Set up an API key authenticator that accepts one freshly generated key.
    ///
    /// Returns the authenticator, the key, and the API keys file path.
    fn make_test_api_key_auth() -> (ApiKeyAuthenticator, String, std::path::PathBuf) {
        let root = make_test_rootdir_with_api_key_lines(&[]);
        let keys_path = root.path().join("etc/varlink-httpd/api-keys");
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(&keys_path, &key, Some("testkey")).unwrap();
        let auth = create_api_key_authenticator(None, None, root.path())
            .unwrap()
            .expect("API keys file exists, authenticator must be created");
        std::mem::forget(root);
        (auth, key, keys_path)
    }

    /// Long enough to pass the length floor; the value itself is irrelevant.
    const TEST_KEY: &str = "vhb_0123456789abcdef0123456789abcdef";

    fn make_api_key_test_router(authenticators: Vec<Box<dyn Authenticator>>) -> Router {
        let tmpdir = tempfile::tempdir().unwrap();
        let path = tmpdir.keep();
        create_router(
            VarlinkSockets::from_path(path.to_str().unwrap()).unwrap(),
            authenticators,
        )
    }

    #[test]
    fn test_api_key_auth_accepts_valid_key() {
        let (auth, key, _) = make_test_api_key_auth();
        let header = format!("Bearer {key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("valid API key must be accepted");
    }

    #[test]
    fn test_api_key_auth_rejects_unknown_key() {
        let (auth, _, _) = make_test_api_key_auth();
        let result = check_request(
            &auth,
            "GET",
            "/sockets",
            Some("Bearer vhb_bogus_0123456789abcdef0123456789"),
            None,
            None,
        );
        assert!(result.unwrap_err().to_string().contains("unknown API key"));
    }

    #[test]
    fn test_api_key_auth_rejects_empty_token() {
        let (auth, _, _) = make_test_api_key_auth();
        // a whitespace-only token must not be hashed and looked up
        for header in ["Bearer ", "Bearer \t "] {
            let result = check_request(&auth, "GET", "/sockets", Some(header), None, None);
            assert_eq!(
                result.unwrap_err().to_string(),
                "empty bearer token",
                "{header:?} should be rejected as empty"
            );
        }
    }

    #[test]
    fn test_api_key_auth_rejects_short_token() {
        let (auth, _, _) = make_test_api_key_auth();
        // a password-style key is refused before it is hashed and looked up
        let result = check_request(
            &auth,
            "GET",
            "/sockets",
            Some("Bearer vhb_hunter2"),
            None,
            None,
        );
        assert_eq!(
            result.unwrap_err().to_string(),
            "API key too short: 11 characters, at least 32 required"
        );
    }

    #[test]
    fn test_api_key_auth_rejects_missing_header() {
        let (auth, _, _) = make_test_api_key_auth();
        let result = check_request(&auth, "GET", "/sockets", None, None, None);
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("missing Authorization header")
        );
    }

    #[test]
    fn test_api_key_auth_rejects_non_bearer_scheme() {
        let (auth, _, _) = make_test_api_key_auth();
        let result = check_request(
            &auth,
            "GET",
            "/sockets",
            Some("Basic dXNlcjpwdw=="),
            None,
            None,
        );
        assert!(result.is_err());
    }

    #[test]
    fn test_api_key_auth_skips_garbage_lines() {
        let root = make_test_rootdir_with_api_key_lines(&[
            "# a comment",
            "",
            "not-an-api-key-line",
            "sha256:tooshort",
            &format!("sha256:{} named", "a".repeat(64)),
            &"b".repeat(64), // missing sha256: prefix
        ]);
        let auth = create_api_key_authenticator(None, None, root.path())
            .unwrap()
            .unwrap();
        assert_eq!(auth.key_count(), 1);
    }

    /// Write an api-keys file holding one fresh key under `root/base/`.
    fn write_api_keys_at(root: &std::path::Path, base: &str) -> String {
        let path = root.join(base).join("varlink-httpd/api-keys");
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(&path, &key, None).unwrap();
        key
    }

    #[test]
    fn test_api_key_auth_config_hierarchy_and_credential() {
        let root = tempfile::tempdir().unwrap();

        // 1. /usr/lib alone is enough to enable api key auth
        let usr_key = write_api_keys_at(root.path(), "usr/lib");
        let auth = create_api_key_authenticator(None, None, root.path())
            .unwrap()
            .expect("a /usr/lib api-keys file must enable the authenticator");
        assert_eq!(auth.key_count(), 1);
        let header = format!("Bearer {usr_key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("key from /usr/lib must be accepted");

        // 2. /etc wins outright: the lower-precedence keys are not merged in
        let etc_key = write_api_keys_at(root.path(), "etc");
        let auth = create_api_key_authenticator(None, None, root.path())
            .unwrap()
            .unwrap();
        assert_eq!(auth.key_count(), 1, "only the /etc file should be read");
        let header = format!("Bearer {etc_key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("key from /etc must be accepted");
        let header = format!("Bearer {usr_key}");
        assert!(
            check_request(&auth, "GET", "/sockets", Some(&header), None, None).is_err(),
            "the shadowed /usr/lib key must not be accepted"
        );

        // 3. a credential is merged on top of the config file
        let creds_dir = tempfile::tempdir().unwrap();
        let cred_key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &creds_dir.path().join("varlink-httpd.api-keys"),
            &cred_key,
            None,
        )
        .unwrap();
        let auth = create_api_key_authenticator(None, Some(creds(&creds_dir)), root.path())
            .unwrap()
            .unwrap();
        assert_eq!(auth.key_count(), 2, "/etc + credential should be merged");
        for key in [&etc_key, &cred_key] {
            let header = format!("Bearer {key}");
            check_request(&auth, "GET", "/sockets", Some(&header), None, None)
                .expect("both merged keys must be accepted");
        }
    }

    #[test]
    fn test_api_key_auth_not_configured_returns_none() {
        let root = tempfile::tempdir().unwrap();
        let auth = create_api_key_authenticator(None, None, root.path()).unwrap();
        assert!(
            auth.is_none(),
            "no API keys file anywhere: no authenticator"
        );
    }

    #[test]
    fn test_api_key_auth_explicit_flag_allows_missing_file() {
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("api-keys");
        let auth = create_api_key_authenticator(
            Some(keys_path.clone()),
            None,
            std::path::Path::new("/nonexistent"),
        )
        .unwrap()
        .expect("explicit --api-keys must always enable the authenticator");
        assert_eq!(auth.key_count(), 0);

        // The file appearing later is picked up without a restart.
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(&keys_path, &key, None).unwrap();
        let header = format!("Bearer {key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("API key from newly appeared file must be accepted");
    }

    #[test]
    fn test_api_key_auth_merges_globbed_credentials() {
        let root = make_test_rootdir_with_api_key_lines(&[]);
        let etc_key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &root.path().join("etc/varlink-httpd/api-keys"),
            &etc_key,
            None,
        )
        .unwrap();

        let creds_dir = tempfile::tempdir().unwrap();
        let well_known_key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &creds_dir.path().join("varlink-httpd.api-keys"),
            &well_known_key,
            None,
        )
        .unwrap();
        let globbed_key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &creds_dir.path().join("varlink-httpd.api-keys.provider-a"),
            &globbed_key,
            None,
        )
        .unwrap();

        let auth = create_api_key_authenticator(None, Some(creds(&creds_dir)), root.path())
            .unwrap()
            .unwrap();
        assert_eq!(
            auth.key_count(),
            3,
            "/etc + well-known credential + per-provider credential should be merged"
        );
        for key in [&etc_key, &well_known_key, &globbed_key] {
            let header = format!("Bearer {key}");
            check_request(&auth, "GET", "/sockets", Some(&header), None, None)
                .expect("every merged source must be accepted");
        }
    }

    #[test]
    fn test_api_key_auth_globbed_credential_alone_enables_auth() {
        let root = tempfile::tempdir().unwrap();
        let creds_dir = tempfile::tempdir().unwrap();
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &creds_dir.path().join("varlink-httpd.api-keys.only"),
            &key,
            None,
        )
        .unwrap();

        let auth = create_api_key_authenticator(None, Some(creds(&creds_dir)), root.path())
            .unwrap()
            .expect("a globbed credential alone must enable the authenticator");
        let header = format!("Bearer {key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("the globbed key must be accepted");
    }

    #[test]
    fn test_api_key_auth_globbed_credential_appears_and_vanishes() {
        let root = make_test_rootdir_with_api_key_lines(&[]);
        let etc_key = crate::auth_api_key::generate_api_key();
        append_api_key(
            &root.path().join("etc/varlink-httpd/api-keys"),
            &etc_key,
            None,
        )
        .unwrap();
        let creds_dir = tempfile::tempdir().unwrap();
        let auth = create_api_key_authenticator(None, Some(creds(&creds_dir)), root.path())
            .unwrap()
            .unwrap();

        // a provider dropping in its own credential needs no restart
        let late_key = crate::auth_api_key::generate_api_key();
        let cred = creds_dir.path().join("varlink-httpd.api-keys.late");
        append_api_key(&cred, &late_key, None).unwrap();
        let header = format!("Bearer {late_key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("a credential appearing later must be picked up");

        // and removing it revokes the keys it contributed
        std::fs::remove_file(&cred).unwrap();
        assert!(
            check_request(&auth, "GET", "/sockets", Some(&header), None, None).is_err(),
            "a removed credential must not keep working"
        );
        let etc_header = format!("Bearer {etc_key}");
        check_request(&auth, "GET", "/sockets", Some(&etc_header), None, None)
            .expect("the remaining sources must still work");
    }

    /// A credentials directory that cannot be listed must not look like
    /// "all credentials were removed" and revoke their keys.
    #[test]
    fn test_api_key_auth_unreadable_credentials_dir_keeps_cached_keys() {
        let root = tempfile::tempdir().unwrap();
        let creds_dir = root.path().join("credentials");
        std::fs::create_dir(&creds_dir).unwrap();
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(&creds_dir.join("varlink-httpd.api-keys"), &key, None).unwrap();
        let auth = create_api_key_authenticator(None, Some(creds(&creds_dir)), root.path())
            .unwrap()
            .unwrap();
        let header = format!("Bearer {key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None).unwrap();

        // a regular file in place of the directory makes read_dir() fail
        // with ENOTDIR, which is not the "no credentials" NotFound case
        std::fs::remove_dir_all(&creds_dir).unwrap();
        std::fs::write(&creds_dir, b"").unwrap();
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("an enumeration error must keep the cached keys");
        assert_eq!(auth.key_count(), 1);
    }

    /// One source that cannot be stat()ed must not stop the others from
    /// being refreshed.
    #[test]
    fn test_api_key_auth_broken_source_does_not_block_reload() {
        let dir = tempfile::tempdir().unwrap();
        let good = dir.path().join("good/api-keys");
        let key = crate::auth_api_key::generate_api_key();
        append_api_key(&good, &key, None).unwrap();
        // does not exist yet, so startup treats it as a tracked absence
        let broken = dir.path().join("broken/api-keys");
        let auth = ApiKeyAuthenticator::new(
            // the broken one first: a bail-on-first-error loop never reaches
            // the good one
            vec![broken.clone(), good.clone()],
            None,
        )
        .unwrap();
        assert_eq!(auth.key_count(), 1);

        // a regular file where the parent directory should be makes stat()
        // fail with ENOTDIR from now on
        std::fs::write(broken.parent().unwrap(), b"").unwrap();
        let late_key = crate::auth_api_key::generate_api_key();
        append_api_key(&good, &late_key, None).unwrap();
        let header = format!("Bearer {late_key}");
        check_request(&auth, "GET", "/sockets", Some(&header), None, None)
            .expect("the readable source must still be reloaded");
        assert_eq!(auth.key_count(), 2);
    }

    #[test]
    fn test_api_key_auth_drops_keys_when_file_removed() {
        let (auth, key, keys_path) = make_test_api_key_auth();
        std::fs::remove_file(&keys_path).unwrap();
        let header = format!("Bearer {key}");
        let result = check_request(&auth, "GET", "/sockets", Some(&header), None, None);
        assert!(
            result.is_err(),
            "API key from removed file must be rejected"
        );
        assert_eq!(auth.key_count(), 0);
    }

    #[test]
    fn test_gen_api_key_default_name_is_hash_prefix() {
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("api-keys");
        let name = append_api_key(&keys_path, TEST_KEY, None).unwrap();
        assert_eq!(name.len(), 8);
        let content = std::fs::read_to_string(&keys_path).unwrap();
        assert!(content.contains(&name));
    }

    #[test]
    fn test_gen_api_key_rejects_whitespace_in_name() {
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("api-keys");
        assert!(append_api_key(&keys_path, TEST_KEY, Some("bad name")).is_err());
    }

    #[test]
    fn test_gen_api_key_rejects_empty_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("api-keys");
        let err = append_api_key(&keys_path, "", None).unwrap_err();
        assert_eq!(err.to_string(), "empty API key");
        assert!(
            !keys_path.exists(),
            "nothing should be written for an empty key"
        );
    }

    #[test]
    fn test_gen_api_key_rejects_short_key() {
        let dir = tempfile::tempdir().unwrap();
        let keys_path = dir.path().join("api-keys");
        let err = append_api_key(&keys_path, "vhb_hunter2", None).unwrap_err();
        assert_eq!(
            err.to_string(),
            "API key too short: 11 characters, at least 32 required"
        );
        assert!(
            !keys_path.exists(),
            "nothing should be written for a short key"
        );
    }

    #[tokio::test]
    async fn test_api_key_auth_via_router() {
        let (auth, key, _) = make_test_api_key_auth();
        let app = make_api_key_test_router(vec![Box::new(auth)]);

        let response = app
            .clone()
            .oneshot(
                Request::get("/services")
                    .header("Authorization", format!("Bearer {key}"))
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let response = app
            .oneshot(Request::get("/services").body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
} // mod apikey_tests
