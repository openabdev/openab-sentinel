//! Regression test: starting `auth-proxy` in passthrough mode with `[notify]` configured
//! alongside APNs wiring must not panic in `PtApp::set_notifier` (`Arc::get_mut` ordering).

use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn free_loopback_addr() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral loopback port");
    listener.local_addr().expect("local addr")
}

#[test]
fn passthrough_startup_with_notify_and_apns_wiring_does_not_panic() {
    let tmp = TempDir::new("sentinel-startup-notify");
    let token_path = tmp.0.join("notify-token");
    {
        let mut f = fs::File::create(&token_path).expect("create token file");
        f.write_all(b"123456:TESTTOKEN\n")
            .expect("write token file");
    }
    fs::set_permissions(&token_path, fs::Permissions::from_mode(0o600)).expect("chmod token file");

    let proxy_addr = free_loopback_addr();
    let approval_addr = free_loopback_addr();
    let hash = "a".repeat(64);
    let policy = format!(
        r#"version = 1

[listen]
proxy = "{proxy_addr}"

[passthrough]
public_authority = "gate.example.test"

[[identity]]
name = "pilot"
caller_key_sha256 = "{hash}"

[[route]]
name = "api"
host = "api.example.test"
mode = "passthrough"

[[grant]]
identity = "pilot"
route = "api"
decision = "hold"
methods = ["POST"]
path_patterns = ["/v1/items/*"]

[approval]
listen = "{approval_addr}"
user = "owner"
password_sha256 = "{hash}"
public_base_url = "https://approve.example.test"

[notify]
kind = "telegram"
token_file = "{token_file}"
chat_id = "-1001234567890"
approval_url_base = "https://approve.example.test"
"#,
        token_file = token_path.display(),
    );
    let policy_path = tmp.0.join("policy.toml");
    fs::write(&policy_path, policy).expect("write policy");

    let mut cmd = Command::new(env!("CARGO_BIN_EXE_auth-proxy"));
    cmd.arg("--config")
        .arg(&policy_path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped());
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("SENTINEL_APNS_") {
            cmd.env_remove(key);
        }
    }

    let mut child = cmd.spawn().expect("spawn auth-proxy");
    let stderr_pipe = child.stderr.take().expect("stderr piped");
    let stderr_buf = Arc::new(Mutex::new(String::new()));
    let stderr_buf_reader = Arc::clone(&stderr_buf);
    let (ready_tx, ready_rx) = mpsc::channel();
    let stderr_thread = std::thread::spawn(move || {
        let mut sent_ready = false;
        let reader = BufReader::new(stderr_pipe);
        for line in reader.lines() {
            match line {
                Ok(line) => {
                    let is_ready = line.contains("auth-proxy: listening");
                    if let Ok(mut buf) = stderr_buf_reader.lock() {
                        buf.push_str(&line);
                        buf.push('\n');
                    }
                    if is_ready && !sent_ready {
                        sent_ready = true;
                        let _ = ready_tx.send(true);
                    }
                }
                Err(_) => break,
            }
        }
        if !sent_ready {
            let _ = ready_tx.send(false);
        }
    });

    let ready = ready_rx
        .recv_timeout(Duration::from_secs(5))
        .unwrap_or(false);

    let _ = Command::new("kill")
        .arg("-TERM")
        .arg(child.id().to_string())
        .status();

    let wait_deadline = Instant::now() + Duration::from_secs(5);
    let mut exit_status = None;
    let mut killed = false;
    while Instant::now() < wait_deadline {
        if let Some(status) = child.try_wait().expect("try_wait auth-proxy") {
            exit_status = Some(status);
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    if exit_status.is_none() {
        killed = true;
        let _ = child.kill();
        exit_status = Some(child.wait().expect("wait auth-proxy after SIGKILL"));
    }

    let _ = stderr_thread.join();
    let stderr = stderr_buf.lock().map(|b| b.clone()).unwrap_or_default();

    assert!(
        ready,
        "auth-proxy did not log `auth-proxy: listening` in time; status={exit_status:?}; stderr={stderr}"
    );
    assert!(
        !killed,
        "auth-proxy did not exit within timeout after SIGTERM (escalated to SIGKILL); stderr={stderr}"
    );
    assert!(
        !stderr.contains("panic"),
        "auth-proxy panicked on startup: {stderr}"
    );
    assert!(
        exit_status.is_some_and(|s| s.success()),
        "expected clean SIGTERM exit, got {exit_status:?}; stderr={stderr}"
    );
}
