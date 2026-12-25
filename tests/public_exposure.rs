#![cfg(unix)]
#![forbid(unsafe_code)]

use std::net::SocketAddr;
use std::os::unix::process::ExitStatusExt;
use std::process::{Child, Command as StdCommand, Stdio};
use std::sync::Arc;
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use getrandom::rand_core::UnwrapErr;
use log::{Level, LevelFilter, Log, Metadata, Record};
use narrowd::config::AppConfig;
use narrowd::sshd;
use nix::unistd::{User, getuid};
use russh::ChannelMsg;
use russh::client;
use russh::keys::{PrivateKey, PrivateKeyWithHashAlg, ssh_key};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

struct AcceptAnyServerKey;

struct TestLogger;

static LOGGER_INIT: Once = Once::new();
static LOG_ENTRIES: OnceLock<Mutex<Vec<String>>> = OnceLock::new();

impl client::Handler for AcceptAnyServerKey {
    type Error = russh::Error;

    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

impl Log for TestLogger {
    fn enabled(&self, metadata: &Metadata<'_>) -> bool {
        metadata.level() <= Level::Warn
    }

    fn log(&self, record: &Record<'_>) {
        if !self.enabled(record.metadata()) {
            return;
        }

        if let Some(entries) = LOG_ENTRIES.get() {
            entries.lock().unwrap().push(format!(
                "{} {}",
                match record.level() {
                    Level::Error => "ERROR",
                    Level::Warn => "WARN",
                    Level::Info => "INFO",
                    Level::Debug => "DEBUG",
                    Level::Trace => "TRACE",
                },
                record.args()
            ));
        }
    }

    fn flush(&self) {}
}

#[tokio::test]
async fn closes_silent_clients_after_banner_timeout() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.client_banner_timeout = Duration::from_millis(150);
        config.login_grace_time = Duration::from_millis(600);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut stream = TcpStream::connect(addr).await?;
    let banner = read_banner(&mut stream).await?;
    assert!(banner.starts_with(b"SSH-2.0-"));

    sleep(Duration::from_millis(250)).await;
    wait_for_close(&mut stream, Duration::from_millis(400)).await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn closes_banner_only_clients_after_login_grace_time() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_millis(200);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut stream = TcpStream::connect(addr).await?;
    let _banner = read_banner(&mut stream).await?;
    stream.write_all(b"SSH-2.0-test-client\r\n").await?;

    // Allow the server to advance into KEX before we wait for the hard pre-auth deadline.
    let _ = read_some(&mut stream, Duration::from_millis(100)).await;

    sleep(Duration::from_millis(250)).await;
    wait_for_close(&mut stream, Duration::from_millis(400)).await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn closes_banner_only_clients_after_kex_start_timeout() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.client_banner_timeout = Duration::from_millis(500);
        config.kex_start_timeout = Duration::from_millis(150);
        config.login_grace_time = Duration::from_secs(2);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut stream = TcpStream::connect(addr).await?;
    let _banner = read_banner(&mut stream).await?;
    stream.write_all(b"SSH-2.0-test-client\r\n").await?;

    sleep(Duration::from_millis(250)).await;
    wait_for_close(&mut stream, Duration::from_millis(400)).await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn authenticated_sessions_release_unauth_slots() -> Result<()> {
    let tempdir = TempDir::new()?;
    let client_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys = format!("{}\n", client_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.max_unauth_connections_global = 1;
        config.max_unauth_connections_per_ip = 1;
        config.max_unauth_connections_per_subnet = 4;
        config.new_connections_per_minute_per_ip = 60;
        config.new_connections_burst_per_ip = 8;
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut session = connect_client(addr).await?;
    let auth = session
        .authenticate_publickey(
            &daemon_username()?,
            PrivateKeyWithHashAlg::new(Arc::clone(&client_key), None),
        )
        .await?;
    assert!(
        auth.success(),
        "expected successful public-key authentication"
    );

    let mut second = TcpStream::connect(addr).await?;
    let banner = read_banner(&mut second).await?;
    assert!(banner.starts_with(b"SSH-2.0-"));

    session
        .disconnect(russh::Disconnect::ByApplication, "", "")
        .await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn exec_requests_run_through_executor_process() -> Result<()> {
    let tempdir = TempDir::new()?;
    let client_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys = format!("{}\n", client_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let (command, expected_stdout) = if cfg!(windows) {
        ("cmd /c echo executor-ok", "executor-ok\r\n")
    } else {
        ("printf 'executor-ok\\n'", "executor-ok\n")
    };
    let result = exec_with_key(addr, Arc::clone(&client_key), command).await?;
    assert_eq!(result.exit_status, 0);
    assert_eq!(result.stdout, expected_stdout);
    assert!(result.stderr.is_empty());

    task.abort();
    Ok(())
}

#[tokio::test]
async fn main_binary_sets_no_new_privs_only_on_the_preauth_process() -> Result<()> {
    let tempdir = TempDir::new()?;
    let client_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys = format!("{}\n", client_key.public_key().to_openssh()?);
    let (host_key, authorized_keys_path) = write_binary_server_keys(&tempdir, &authorized_keys)?;
    let (mut server, addr) =
        spawn_ready_binary_server(&tempdir, &host_key, &authorized_keys_path).await?;

    let server_status = std::fs::read_to_string(format!("/proc/{}/status", server.pid()))
        .context("failed to read server /proc status")?;
    assert_eq!(parse_no_new_privs(&server_status), Some(1));
    assert_eq!(parse_seccomp_mode(&server_status), Some(2));

    let result = exec_with_key(
        addr,
        Arc::clone(&client_key),
        "grep '^NoNewPrivs:' /proc/self/status",
    )
    .await?;
    assert_eq!(result.exit_status, 0);
    assert_eq!(parse_no_new_privs(&result.stdout), Some(0));

    server.stop()?;
    Ok(())
}

#[tokio::test]
async fn interactive_shell_sessions_do_not_inherit_no_new_privs() -> Result<()> {
    let tempdir = TempDir::new()?;
    let client_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys = format!("{}\n", client_key.public_key().to_openssh()?);
    let (host_key, authorized_keys_path) = write_binary_server_keys(&tempdir, &authorized_keys)?;
    let (mut server, addr) =
        spawn_ready_binary_server(&tempdir, &host_key, &authorized_keys_path).await?;

    let result = shell_with_key(
        addr,
        Arc::clone(&client_key),
        "grep '^NoNewPrivs:' /proc/self/status\nexit\n",
    )
    .await?;
    assert_eq!(result.exit_status, 0);
    assert_eq!(parse_no_new_privs(&result.stdout), Some(0));

    server.stop()?;
    Ok(())
}

#[test]
fn internal_preauth_sandbox_probe_blocks_writes_and_exec() -> Result<()> {
    let tempdir = TempDir::new()?;
    let probe_path = tempdir.path().join("authorized_keys");
    std::fs::write(&probe_path, "probe-key\n")
        .with_context(|| format!("failed to write {}", probe_path.display()))?;

    let output = StdCommand::new(env!("CARGO_BIN_EXE_narrowd"))
        .arg("--internal-preauth-sandbox-probe")
        .arg(&probe_path)
        .output()
        .context("failed to run internal pre-auth sandbox probe")?;

    if !output.status.success() {
        anyhow::bail!(
            "sandbox probe failed: stdout={} stderr={}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    let stdout = String::from_utf8(output.stdout).context("probe stdout was not valid UTF-8")?;
    assert_eq!(parse_probe_flag(&stdout, "read_ok"), Some(1));
    assert_eq!(parse_probe_flag(&stdout, "write_denied"), Some(1));
    assert_eq!(parse_probe_flag(&stdout, "exec_denied"), Some(1));
    assert_eq!(parse_probe_flag(&stdout, "socket_eperm"), Some(1));
    assert_eq!(parse_probe_flag(&stdout, "seccomp_mode"), Some(2));
    Ok(())
}

#[test]
fn internal_preauth_sandbox_kills_unallowed_syscalls() -> Result<()> {
    let tempdir = TempDir::new()?;
    let probe_path = tempdir.path().join("authorized_keys");
    std::fs::write(&probe_path, "probe-key\n")
        .with_context(|| format!("failed to write {}", probe_path.display()))?;

    let output = StdCommand::new(env!("CARGO_BIN_EXE_narrowd"))
        .arg("--internal-preauth-default-deny-probe")
        .arg(&probe_path)
        .output()
        .context("failed to run default-deny seccomp probe")?;

    assert!(
        !output.status.success(),
        "default-deny probe unexpectedly succeeded: stdout={} stderr={}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), None);
    assert_eq!(output.status.signal(), Some(nix::libc::SIGSYS));
    Ok(())
}

#[tokio::test]
async fn rejects_connections_over_global_unauth_limit_before_banner() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.max_unauth_connections_global = 1;
        config.max_unauth_connections_per_ip = 4;
        config.max_unauth_connections_per_subnet = 8;
        config.new_connections_per_minute_per_ip = 60;
        config.new_connections_burst_per_ip = 8;
        config.client_banner_timeout = Duration::from_secs(1);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut first = TcpStream::connect(addr).await?;
    let banner = read_banner(&mut first).await?;
    assert!(banner.starts_with(b"SSH-2.0-"));

    let mut second = TcpStream::connect(addr).await?;
    expect_close_without_banner(&mut second, Duration::from_millis(300)).await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn rejects_connections_over_per_ip_unauth_limit_before_banner() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.max_unauth_connections_global = 8;
        config.max_unauth_connections_per_ip = 1;
        config.max_unauth_connections_per_subnet = 8;
        config.new_connections_per_minute_per_ip = 60;
        config.new_connections_burst_per_ip = 8;
        config.client_banner_timeout = Duration::from_secs(1);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut first = TcpStream::connect(addr).await?;
    let banner = read_banner(&mut first).await?;
    assert!(banner.starts_with(b"SSH-2.0-"));

    let mut second = TcpStream::connect(addr).await?;
    expect_close_without_banner(&mut second, Duration::from_millis(300)).await?;

    task.abort();
    Ok(())
}

#[tokio::test]
async fn failed_logins_are_refused_for_longer_each_time() -> Result<()> {
    let tempdir = TempDir::new()?;
    let good_key = generate_ed25519_key()?;
    let wrong_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys = format!("{}\n", good_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.max_unauth_connections_global = 4;
        config.max_unauth_connections_per_ip = 4;
        config.max_unauth_connections_per_subnet = 8;
        config.new_connections_per_minute_per_ip = 60;
        config.new_connections_burst_per_ip = 8;
        config.penalties.enabled = true;
        config.penalties.authentication_failed = Duration::from_millis(400);
        config.auth_rejection_time = Duration::from_millis(20);
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_millis(500);
    })?;
    let (addr, task) = spawn_server(config).await?;

    for wait in [400, 800] {
        let mut session = connect_client(addr).await?;
        let auth = session
            .authenticate_publickey(
                &daemon_username()?,
                PrivateKeyWithHashAlg::new(Arc::clone(&wrong_key), None),
            )
            .await?;
        assert!(!auth.success(), "wrong key should not authenticate");
        drop(session);
        sleep(Duration::from_millis(wait - 200)).await;
        let mut refused = TcpStream::connect(addr).await?;
        expect_close_without_banner(&mut refused, Duration::from_millis(150)).await?;
        sleep(Duration::from_millis(400)).await;
    }

    let mut recovered = TcpStream::connect(addr).await?;
    assert_eq!(read_banner(&mut recovered).await?, b"SSH-2.0-ssh\r\n");

    task.abort();
    Ok(())
}

#[tokio::test]
async fn repeated_auth_rejects_are_log_limited() -> Result<()> {
    install_test_logger();
    clear_test_logs();

    let tempdir = TempDir::new()?;
    let wrong_key = Arc::new(generate_ed25519_key()?);
    let config = test_config(&tempdir, "", |config| {
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
        config.new_connections_per_minute_per_ip = 120;
        config.new_connections_burst_per_ip = 16;
    })?;
    let (addr, task) = spawn_server(config).await?;
    let wrong_user = "wrong-user-log-limit-test";

    for _ in 0..5 {
        let mut session = connect_client(addr).await?;
        let auth = session
            .authenticate_publickey(
                wrong_user,
                PrivateKeyWithHashAlg::new(Arc::clone(&wrong_key), None),
            )
            .await?;
        assert!(!auth.success(), "wrong username should not authenticate");
    }

    let logs = test_logs();
    let matching_logs = logs
        .iter()
        .filter(|entry| {
            entry.contains("event=auth_rejected") && entry.contains("category=auth-reject-username")
        })
        .count();

    assert_eq!(
        matching_logs, 1,
        "expected only the first repeated auth warning to be logged"
    );
    assert!(
        logs.iter().all(|entry| !entry.contains(wrong_user)),
        "authentication logs must not contain the requested login user"
    );

    task.abort();
    Ok(())
}

#[tokio::test]
async fn malformed_preauth_packets_do_not_kill_the_listener() -> Result<()> {
    let tempdir = TempDir::new()?;
    let config = test_config(&tempdir, "", |config| {
        config.client_banner_timeout = Duration::from_millis(500);
        config.kex_start_timeout = Duration::from_secs(1);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    let mut malformed = TcpStream::connect(addr).await?;
    let _banner = read_banner(&mut malformed).await?;
    malformed.write_all(b"SSH-2.0-test-client\r\n").await?;
    malformed.write_all(&[0, 0, 0, 0, 0]).await?;
    wait_for_close(&mut malformed, Duration::from_millis(400)).await?;

    let mut healthy = TcpStream::connect(addr).await?;
    let banner = read_banner(&mut healthy).await?;
    assert!(banner.starts_with(b"SSH-2.0-"));

    task.abort();
    Ok(())
}

#[tokio::test]
async fn reloads_authorized_keys_after_file_change() -> Result<()> {
    let tempdir = TempDir::new()?;
    let first_key = Arc::new(generate_ed25519_key()?);
    let second_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys_path = tempdir.path().join("authorized_keys");
    let authorized_keys = format!("{}\n", first_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.authorized_keys_reload_interval = Duration::from_millis(30);
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    assert!(authenticate_with_key(addr, Arc::clone(&first_key)).await?);
    assert!(!authenticate_with_key(addr, Arc::clone(&second_key)).await?);

    sleep(Duration::from_millis(60)).await;
    tokio::fs::write(
        &authorized_keys_path,
        format!("{}\n", second_key.public_key().to_openssh()?),
    )
    .await?;
    sleep(Duration::from_millis(80)).await;

    assert!(!authenticate_with_key(addr, Arc::clone(&first_key)).await?);
    assert!(authenticate_with_key(addr, Arc::clone(&second_key)).await?);

    task.abort();
    Ok(())
}

#[tokio::test]
async fn keeps_last_known_good_authorized_keys_after_failed_reload() -> Result<()> {
    let tempdir = TempDir::new()?;
    let first_key = Arc::new(generate_ed25519_key()?);
    let second_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys_path = tempdir.path().join("authorized_keys");
    let authorized_keys = format!("{}\n", first_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.authorized_keys_reload_interval = Duration::from_millis(30);
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
        // Five connections follow each other here; the default burst is four.
        config.new_connections_burst_per_ip = 8;
    })?;
    let (addr, task) = spawn_server(config).await?;

    assert!(authenticate_with_key(addr, Arc::clone(&first_key)).await?);

    sleep(Duration::from_millis(60)).await;
    tokio::fs::write(
        &authorized_keys_path,
        format!(
            "{}\n{}\n",
            first_key.public_key().to_openssh()?,
            first_key.public_key().to_openssh()?
        ),
    )
    .await?;
    sleep(Duration::from_millis(80)).await;

    assert!(authenticate_with_key(addr, Arc::clone(&first_key)).await?);
    assert!(!authenticate_with_key(addr, Arc::clone(&second_key)).await?);

    sleep(Duration::from_millis(60)).await;
    tokio::fs::write(
        &authorized_keys_path,
        format!("{}\n", second_key.public_key().to_openssh()?),
    )
    .await?;
    sleep(Duration::from_millis(80)).await;

    assert!(!authenticate_with_key(addr, Arc::clone(&first_key)).await?);
    assert!(authenticate_with_key(addr, Arc::clone(&second_key)).await?);

    task.abort();
    Ok(())
}

#[tokio::test]
async fn uses_warm_authorized_keys_cache_without_retouching_disk_each_auth() -> Result<()> {
    let tempdir = TempDir::new()?;
    let first_key = Arc::new(generate_ed25519_key()?);
    let authorized_keys_path = tempdir.path().join("authorized_keys");
    let authorized_keys = format!("{}\n", first_key.public_key().to_openssh()?);
    let config = test_config(&tempdir, &authorized_keys, |config| {
        config.authorized_keys_reload_interval = Duration::from_secs(60);
        config.client_banner_timeout = Duration::from_millis(500);
        config.login_grace_time = Duration::from_secs(1);
    })?;
    let (addr, task) = spawn_server(config).await?;

    assert!(authenticate_with_key(addr, Arc::clone(&first_key)).await?);
    tokio::fs::remove_file(&authorized_keys_path).await?;

    // This would fail immediately if auth re-read the file on every attempt.
    assert!(authenticate_with_key(addr, Arc::clone(&first_key)).await?);

    task.abort();
    Ok(())
}

fn test_config(
    tempdir: &TempDir,
    authorized_keys: &str,
    adjust: impl FnOnce(&mut AppConfig),
) -> Result<AppConfig> {
    let mut config = AppConfig::defaults()?;
    let host_key = tempdir.path().join("ssh_host_ed25519_key");
    let authorized_keys_file = tempdir.path().join("authorized_keys");

    generate_ed25519_key()?
        .write_openssh_file(&host_key, ssh_key::LineEnding::LF)
        .with_context(|| format!("failed to write host key {}", host_key.display()))?;
    std::fs::write(&authorized_keys_file, authorized_keys).with_context(|| {
        format!(
            "failed to write authorized_keys file {}",
            authorized_keys_file.display()
        )
    })?;

    config.listen_address = "127.0.0.1".to_string();
    config.port = 0;
    config.host_keys = vec![host_key];
    config.authorized_keys_file = authorized_keys_file;
    config.auth_rejection_time = Duration::from_millis(10);
    config.keepalive_interval = Duration::from_secs(1);
    config.keepalive_max = 2;
    // All clients of these tests have one address.
    config.penalties.enabled = false;
    adjust(&mut config);
    Ok(config)
}

async fn spawn_server(config: AppConfig) -> Result<(SocketAddr, JoinHandle<Result<()>>)> {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
    let addr = listener.local_addr()?;
    let executor_program = Some(std::ffi::OsString::from(env!("CARGO_BIN_EXE_narrowd")));
    let task = tokio::spawn(async move {
        sshd::run_on_listener_unsandboxed_for_tests(config, listener, executor_program).await
    });

    sleep(Duration::from_millis(50)).await;
    Ok((addr, task))
}

#[tokio::test]
async fn the_port_is_closed_until_a_known_key_knocks() -> Result<()> {
    let tempdir = TempDir::new()?;
    let key = generate_ed25519_key()?;
    let public = format!("{}\n", key.public_key().to_openssh()?);
    let knock_keys = tempdir.path().join("knock_keys");
    std::fs::write(&knock_keys, &public)?;
    let knock_port = std::net::UdpSocket::bind(("127.0.0.1", 0))?
        .local_addr()?
        .port();
    let config = test_config(&tempdir, &public, |config| {
        config.knock_keys_file = Some(knock_keys);
        config.knock_port = knock_port;
        config.knock_open_time = Duration::from_secs(2);
    })?;
    let (addr, task) = spawn_server(config).await?;
    let is_closed = || async {
        // Without the kernel's filter it is closed at once instead.
        match timeout(Duration::from_millis(500), TcpStream::connect(addr)).await {
            Err(_) => true,
            Ok(Err(_)) => true,
            Ok(Ok(mut stream)) => !matches!(stream.read_u8().await, Ok(b'S')),
        }
    };
    let socket = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await?;
    let knock = |key: &PrivateKey, random: &str| -> Result<String> {
        let time = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
        let line = format!("stormssh-knock 1 {} {random}\n", time.as_secs());
        let signature = ssh_key::SshSig::sign(
            key,
            "knock@stormssh",
            ssh_key::HashAlg::Sha512,
            line.as_bytes(),
        )?;
        Ok(line + &signature.to_pem(ssh_key::LineEnding::LF)?)
    };
    assert!(is_closed().await);
    let stranger = knock(&generate_ed25519_key()?, &"1".repeat(32))?;
    socket
        .send_to(stranger.as_bytes(), ("127.0.0.1", knock_port))
        .await?;
    assert!(is_closed().await);

    let good = knock(&key, &"2".repeat(32))?;
    socket
        .send_to(good.as_bytes(), ("127.0.0.1", knock_port))
        .await?;
    sleep(Duration::from_millis(100)).await;
    let mut session = connect_client(addr).await?;
    let login = session
        .authenticate_publickey(
            &daemon_username()?,
            PrivateKeyWithHashAlg::new(Arc::new(key), None),
        )
        .await?;
    assert!(login.success());
    sleep(Duration::from_millis(2200)).await;
    assert!(is_closed().await);
    // The same packet does not open it again, and the connection is still there.
    socket
        .send_to(good.as_bytes(), ("127.0.0.1", knock_port))
        .await?;
    assert!(is_closed().await);
    session.channel_open_session().await?;

    task.abort();
    Ok(())
}

async fn connect_client(
    addr: SocketAddr,
) -> Result<client::Handle<AcceptAnyServerKey>, russh::Error> {
    let config = Arc::new(client::Config::default());
    client::connect(config, addr, AcceptAnyServerKey).await
}

async fn authenticate_with_key(addr: SocketAddr, key: Arc<PrivateKey>) -> Result<bool> {
    let mut session = connect_client(addr).await.map_err(anyhow::Error::from)?;
    let auth = session
        .authenticate_publickey(&daemon_username()?, PrivateKeyWithHashAlg::new(key, None))
        .await
        .map_err(anyhow::Error::from)?;

    Ok(auth.success())
}

async fn exec_with_key(
    addr: SocketAddr,
    key: Arc<PrivateKey>,
    command: &str,
) -> Result<ExecResult> {
    let mut session = connect_client(addr).await.map_err(anyhow::Error::from)?;
    let auth = session
        .authenticate_publickey(&daemon_username()?, PrivateKeyWithHashAlg::new(key, None))
        .await
        .map_err(anyhow::Error::from)?;
    if !auth.success() {
        anyhow::bail!("public-key authentication failed");
    }

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(anyhow::Error::from)?;
    channel
        .exec(true, command)
        .await
        .map_err(anyhow::Error::from)?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;

    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, .. } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            _ => {}
        }
    }

    Ok(ExecResult {
        stdout: String::from_utf8(stdout).context("stdout was not valid UTF-8")?,
        stderr: String::from_utf8(stderr).context("stderr was not valid UTF-8")?,
        exit_status: exit_status.context("exec request did not report an exit status")?,
    })
}

async fn shell_with_key(addr: SocketAddr, key: Arc<PrivateKey>, input: &str) -> Result<ExecResult> {
    let mut session = connect_client(addr).await.map_err(anyhow::Error::from)?;
    let auth = session
        .authenticate_publickey(&daemon_username()?, PrivateKeyWithHashAlg::new(key, None))
        .await
        .map_err(anyhow::Error::from)?;
    if !auth.success() {
        anyhow::bail!("public-key authentication failed");
    }

    let mut channel = session
        .channel_open_session()
        .await
        .map_err(anyhow::Error::from)?;
    channel
        .request_pty(true, "xterm-256color", 120, 40, 0, 0, &[])
        .await
        .map_err(anyhow::Error::from)?;
    channel
        .request_shell(true)
        .await
        .map_err(anyhow::Error::from)?;
    channel
        .data_bytes(input.as_bytes().to_vec())
        .await
        .map_err(anyhow::Error::from)?;

    let mut stdout = Vec::new();
    let mut stderr = Vec::new();
    let mut exit_status = None;

    while let Some(message) = channel.wait().await {
        match message {
            ChannelMsg::Data { data } => stdout.extend_from_slice(&data),
            ChannelMsg::ExtendedData { data, .. } => stderr.extend_from_slice(&data),
            ChannelMsg::ExitStatus { exit_status: code } => exit_status = Some(code),
            _ => {}
        }
    }

    Ok(ExecResult {
        stdout: String::from_utf8(stdout).context("stdout was not valid UTF-8")?,
        stderr: String::from_utf8(stderr).context("stderr was not valid UTF-8")?,
        exit_status: exit_status.context("shell session did not report an exit status")?,
    })
}

fn install_test_logger() {
    let entries = LOG_ENTRIES.get_or_init(|| Mutex::new(Vec::new()));
    LOGGER_INIT.call_once(|| {
        log::set_boxed_logger(Box::new(TestLogger)).expect("failed to install test logger");
        log::set_max_level(LevelFilter::Trace);
    });
    entries.lock().unwrap().clear();
}

fn clear_test_logs() {
    if let Some(entries) = LOG_ENTRIES.get() {
        entries.lock().unwrap().clear();
    }
}

fn test_logs() -> Vec<String> {
    LOG_ENTRIES
        .get()
        .map(|entries| entries.lock().unwrap().clone())
        .unwrap_or_default()
}

fn generate_ed25519_key() -> Result<PrivateKey> {
    PrivateKey::random(
        &mut UnwrapErr(getrandom::SysRng),
        ssh_key::Algorithm::Ed25519,
    )
    .context("failed to generate ed25519 key")
}

fn daemon_username() -> Result<String> {
    let user = User::from_uid(getuid())
        .context("failed to resolve daemon user")?
        .context("current uid has no passwd entry")?;
    Ok(user.name)
}

fn unused_local_port() -> Result<u16> {
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0))
        .context("failed to bind a temporary local port")?;
    Ok(listener.local_addr()?.port())
}

fn write_binary_server_keys(
    tempdir: &TempDir,
    authorized_keys: &str,
) -> Result<(std::path::PathBuf, std::path::PathBuf)> {
    let host_key = tempdir.path().join("ssh_host_ed25519_key");
    let authorized_keys_path = tempdir.path().join("authorized_keys");

    generate_ed25519_key()?
        .write_openssh_file(&host_key, ssh_key::LineEnding::LF)
        .with_context(|| format!("failed to write host key {}", host_key.display()))?;
    std::fs::write(&authorized_keys_path, authorized_keys).with_context(|| {
        format!(
            "failed to write authorized_keys file {}",
            authorized_keys_path.display()
        )
    })?;

    Ok((host_key, authorized_keys_path))
}

fn write_binary_server_config(
    tempdir: &TempDir,
    port: u16,
    host_key: &std::path::Path,
    authorized_keys_path: &std::path::Path,
) -> Result<std::path::PathBuf> {
    let config_path = tempdir.path().join("narrowd.conf");
    let config = format!(
        "\
Port {port}
ListenAddress 127.0.0.1
HostKey {}
AuthorizedKeysFile {}
Shell /bin/bash
ExecMode shell-login
PermitTTY yes
PermitExec yes
SftpEnabled yes
AllowTcpForwarding yes
AllowRemoteForwarding yes
GatewayPorts no
LogLevel debug
",
        host_key.display(),
        authorized_keys_path.display(),
    );
    std::fs::write(&config_path, config)
        .with_context(|| format!("failed to write config {}", config_path.display()))?;
    Ok(config_path)
}

async fn spawn_ready_binary_server(
    tempdir: &TempDir,
    host_key: &std::path::Path,
    authorized_keys_path: &std::path::Path,
) -> Result<(SpawnedBinaryServer, SocketAddr)> {
    let mut last_err = None;

    for attempt in 1..=5 {
        let port = unused_local_port()?;
        let config_path =
            write_binary_server_config(tempdir, port, host_key, authorized_keys_path)?;
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let mut server = SpawnedBinaryServer::start(&config_path, addr)?;

        match wait_for_binary_server_with_process(&mut server, addr).await {
            Ok(()) => return Ok((server, addr)),
            Err(err) => {
                last_err = Some(err.context(format!(
                    "binary server startup attempt {attempt} on {addr} failed"
                )));
                let _ = server.stop();
                sleep(Duration::from_millis(50)).await;
            }
        }
    }

    Err(last_err.unwrap_or_else(|| anyhow!("binary server failed to start")))
}

async fn wait_for_binary_server_with_process(
    server: &mut SpawnedBinaryServer,
    addr: SocketAddr,
) -> Result<()> {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = server.try_wait()? {
            anyhow::bail!("binary server exited during startup with status {status}");
        }

        if Instant::now() >= deadline {
            anyhow::bail!("binary server did not become ready within 10s");
        }

        if let Ok(mut stream) = TcpStream::connect(addr).await {
            match read_banner(&mut stream).await {
                Ok(banner) if banner.starts_with(b"SSH-2.0-") => return Ok(()),
                Ok(_) => {}
                Err(err) if is_retryable_startup_banner_error(&err) => {}
                Err(err) => return Err(err),
            }
        }

        sleep(Duration::from_millis(50)).await;
    }
}

fn is_retryable_startup_banner_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                matches!(
                    io_err.kind(),
                    std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::ConnectionAborted
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                )
            })
    }) || matches!(
        err.to_string().as_str(),
        message if message.contains("timed out waiting for SSH banner")
            || message.contains("connection closed before sending SSH banner")
    )
}

fn parse_no_new_privs(text: &str) -> Option<u32> {
    let stripped = strip_ansi_escapes(text);
    for line in stripped.lines() {
        if let Some(index) = line.find("NoNewPrivs:") {
            let value = &line[index + "NoNewPrivs:".len()..];
            if let Ok(parsed) = value.trim().parse() {
                return Some(parsed);
            }
        }
    }
    None
}

fn parse_seccomp_mode(text: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix("Seccomp:"))
        .and_then(|value| value.trim().parse().ok())
}

fn parse_probe_flag(text: &str, key: &str) -> Option<u32> {
    text.lines()
        .find_map(|line| line.strip_prefix(&format!("{key}=")))
        .and_then(|value| value.trim().parse().ok())
}

fn strip_ansi_escapes(text: &str) -> String {
    let mut result = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch != '\u{1b}' {
            result.push(ch);
            continue;
        }

        match chars.peek().copied() {
            Some('[') => {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            Some(']') => {
                chars.next();
                while let Some(next) = chars.next() {
                    if next == '\u{7}' {
                        break;
                    }
                    if next == '\u{1b}' && matches!(chars.peek().copied(), Some('\\')) {
                        chars.next();
                        break;
                    }
                }
            }
            _ => {}
        }
    }

    result
}

async fn read_banner(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut banner = Vec::new();
    let mut byte = [0_u8; 1];

    loop {
        let read = timeout(Duration::from_millis(500), stream.read(&mut byte))
            .await
            .context("timed out waiting for SSH banner")??;
        if read == 0 {
            anyhow::bail!("connection closed before sending SSH banner");
        }

        banner.push(byte[0]);
        if byte[0] == b'\n' {
            return Ok(banner);
        }

        if banner.len() > 512 {
            anyhow::bail!("SSH banner exceeded 512 bytes");
        }
    }
}

async fn read_some(stream: &mut TcpStream, wait: Duration) -> Result<Vec<u8>> {
    let mut buffer = vec![0_u8; 4096];
    let read = timeout(wait, stream.read(&mut buffer))
        .await
        .context("timed out waiting for data")??;
    buffer.truncate(read);
    Ok(buffer)
}

async fn wait_for_close(stream: &mut TcpStream, within: Duration) -> Result<()> {
    let deadline = Instant::now() + within;
    let mut buffer = vec![0_u8; 4096];

    loop {
        let now = Instant::now();
        if now >= deadline {
            anyhow::bail!("connection did not close within {:?}", within);
        }

        match timeout(deadline - now, stream.read(&mut buffer)).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Ok(_)) => continue,
            Ok(Err(err))
                if matches!(
                    err.kind(),
                    std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                        | std::io::ErrorKind::UnexpectedEof
                ) =>
            {
                return Ok(());
            }
            Ok(Err(err)) => {
                return Err(err).context("unexpected read error while waiting for close");
            }
            Err(_) => anyhow::bail!("connection did not close within {:?}", within),
        }
    }
}

async fn expect_close_without_banner(stream: &mut TcpStream, within: Duration) -> Result<()> {
    let mut buffer = [0_u8; 512];

    match timeout(within, stream.read(&mut buffer)).await {
        Ok(Ok(0)) => Ok(()),
        Ok(Err(err))
            if matches!(
                err.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
            ) =>
        {
            Ok(())
        }
        Ok(Ok(read)) => {
            anyhow::bail!("expected connection to close before banner, but received {read} bytes")
        }
        Ok(Err(err)) => Err(err).context("unexpected read error"),
        Err(_) => anyhow::bail!("connection stayed open for {:?}", within),
    }
}

struct ExecResult {
    stdout: String,
    stderr: String,
    exit_status: u32,
}

struct SpawnedBinaryServer {
    child: Child,
}

impl SpawnedBinaryServer {
    fn start(config_path: &std::path::Path, addr: SocketAddr) -> Result<Self> {
        let child = StdCommand::new(env!("CARGO_BIN_EXE_narrowd"))
            .arg("--config")
            .arg(config_path)
            .env_remove("RUST_LOG")
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .with_context(|| {
                format!("failed to start the narrowd binary for integration testing on {addr}")
            })?;
        Ok(Self { child })
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>> {
        self.child
            .try_wait()
            .context("failed to poll binary server child status")
    }

    fn stop(&mut self) -> Result<()> {
        let _ = self.child.kill();
        let _ = self.child.wait();
        Ok(())
    }
}

impl Drop for SpawnedBinaryServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
