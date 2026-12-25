use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::{Error as IoError, ErrorKind};
use std::net::SocketAddr;
#[cfg(target_os = "linux")]
use std::os::fd::{AsFd, OwnedFd};
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;

use anyhow::{Context, Result, anyhow};
use futures::FutureExt;
use getrandom::rand_core::UnwrapErr;
use log::{debug, error, info, warn};
#[cfg(unix)]
use nix::unistd::{User, getuid};
use portable_pty::PtySize;
use russh::keys::{Algorithm, PrivateKey, ssh_key};
use russh::server::{self, Auth, Msg, PublicKeyOffer, Session, VerifiedPublicKey};
use russh::{Channel, ChannelId, ChannelMsg, MethodKind, MethodSet};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot};
use tokio::time::{Instant as TokioInstant, Sleep, timeout};

use crate::admission::{AdmissionConfig, AdmissionController, AdmissionGuard, PenaltyReason};
use crate::authorized_keys::{
    AuthorizedKeysReloadEvent, AuthorizedKeysReloadStatus, AuthorizedKeysStore,
};
use crate::config::AppConfig;
use crate::executor::{
    self, ExecutorClient, ProcessInput, ProcessOutput, ProcessRequest, SerializablePtyRequest,
    SerializablePtySize, ServiceStream, is_env_allowed,
};
use crate::knock::{Door, Guard, Knock};
use crate::log_limiter::{LogDecision, LogKey, LogLimiter};
use crate::metrics::ServerMetrics;
use crate::resume::{self, Program, Sessions, Wish};
use crate::rules::{INTERNAL_SFTP, Limits};
use crate::sandbox;

pub async fn run(config: AppConfig) -> Result<()> {
    run_until_shutdown(config, std::future::pending()).await
}

/// Serve on the listening socket that is the standard input, which a service manager
/// or a launcher has opened. `ListenAddress` and `Port` do not count then.
#[cfg(target_os = "linux")]
pub async fn run_on_input(config: AppConfig) -> Result<()> {
    let input = std::io::stdin().as_fd().try_clone_to_owned()?;
    // No program that is started later may get the socket.
    rustix::stdio::dup2_stdin(std::fs::File::open("/dev/null")?)?;
    let listener = listener_from(input).context("the standard input")?;
    serve_sandboxed(config, Some(listener), std::future::pending()).await
}

#[cfg(target_os = "linux")]
fn listener_from(input: OwnedFd) -> Result<TcpListener> {
    if !rustix::net::sockopt::socket_acceptconn(&input).unwrap_or(false) {
        return Err(anyhow!("is not a listening socket"));
    }
    let listener = std::net::TcpListener::from(input);
    listener.local_addr().context("is not a TCP socket")?;
    listener.set_nonblocking(true)?;
    Ok(TcpListener::from_std(listener)?)
}

pub async fn run_until_shutdown<F>(config: AppConfig, shutdown: F) -> Result<()>
where
    F: std::future::Future<Output = ()>,
{
    serve_sandboxed(config, None, shutdown).await
}

async fn serve_sandboxed<F>(
    config: AppConfig,
    listener: Option<TcpListener>,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()>,
{
    if listener.is_some() && config.knock_keys_file.is_some() {
        // Whoever holds that socket starts this program with the first connection, and
        // before that nobody would hear a knock.
        return Err(anyhow!(
            "KnockKeysFile needs a port of our own, and not the socket of a service manager"
        ));
    }
    let state = Arc::new(AppState::bootstrap(config, None)?);
    let listener = match listener {
        Some(listener) => listener,
        None => {
            let place = (state.config.listen_address.as_str(), state.config.port);
            TcpListener::bind(place).await?
        }
    };
    info!(
        "starting narrowd on {} with {} host key(s)",
        listener.local_addr()?,
        state.host_keys.len()
    );
    let door = close_door(&state, &listener).await?;
    sandbox::enable_no_new_privs()?;
    let keys_file = (!state.manages_accounts()).then_some(&*state.config.authorized_keys_file);
    sandbox::apply_preauth_sandbox(keys_file)?;
    run_with_listener_until_shutdown(state, listener, door, shutdown).await
}

/// With `KnockKeysFile`, keep the port closed until somebody knocks.
async fn close_door(state: &AppState, listener: &TcpListener) -> Result<Option<Door>> {
    let config = &state.config;
    let Some(file) = &config.knock_keys_file else {
        return Ok(None);
    };
    #[cfg(unix)]
    if state.manages_accounts() {
        crate::accounts::only_root_changes(file).context("KnockKeysFile")?;
    }
    let guard = Guard::read(file, config.required_rsa_size, config.knock_open_time)?;
    let door = Door::close(guard, listener, config.knock_port).await?;
    info!(
        "event=knock_required udp_port={} open_seconds={}",
        config.knock_port,
        config.knock_open_time.as_secs_f64()
    );
    Ok(Some(door))
}

/// The next thing that happens at the door, and never anything without one.
async fn turn(door: &mut Option<Door>, listener: &TcpListener) -> Option<Knock> {
    match door {
        Some(door) => door.turn(listener).await,
        None => std::future::pending().await,
    }
}

/// Runs the SSH server on an already-bound listener without applying the normal
/// pre-auth hardening layer.
///
/// This intentionally skips `no_new_privs`, seccomp, and Landlock setup. It is
/// meant only for tests or embedders that need to supply their own listener and
/// also own the responsibility for any pre-auth sandboxing they require. The
/// optional `executor_program` override lets test harnesses point session
/// execution at the real `narrowd` binary when `current_exe()` is not suitable.
pub async fn run_on_listener_unsandboxed_for_tests(
    config: AppConfig,
    listener: TcpListener,
    executor_program: Option<OsString>,
) -> Result<()> {
    let state = Arc::new(AppState::bootstrap(config, executor_program)?);
    let door = close_door(&state, &listener).await?;
    run_with_listener_until_shutdown(state, listener, door, std::future::pending()).await
}

async fn run_with_listener_until_shutdown<F>(
    state: Arc<AppState>,
    listener: TcpListener,
    mut door: Option<Door>,
    shutdown: F,
) -> Result<()>
where
    F: std::future::Future<Output = ()>,
{
    let ssh_config = Arc::new(build_ssh_config(&state));
    tokio::pin!(shutdown);

    loop {
        tokio::select! {
            _ = &mut shutdown => {
                break;
            }
            knock = turn(&mut door, &listener) => {
                if let Some(knock) = knock {
                    state.log_knock(knock);
                }
            }
            accepted = listener.accept() => {
                let (socket, peer_addr) = accepted?;
                // The kernel lets nobody else in, if it has the filter.
                if door.as_ref().is_some_and(|door| !door.is_open(peer_addr.ip())) {
                    state.metrics.record_rejected_connection("no-knock");
                    state.warn_limited(
                        None,
                        "no-knock",
                        format!("event=connection_rejected peer={peer_addr} reason=no-knock"),
                    );
                    continue;
                }
                let state = Arc::clone(&state);
                let ssh_config = Arc::clone(&ssh_config);

                let _task = spawn_supervised_connection(peer_addr, async move {
                    serve_connection(state, ssh_config, socket, peer_addr).await
                });
            }
        }
    }

    Ok(())
}

fn spawn_supervised_connection<F>(peer_addr: SocketAddr, future: F) -> tokio::task::JoinHandle<()>
where
    F: std::future::Future<Output = Result<()>> + Send + 'static,
{
    tokio::spawn(async move {
        match AssertUnwindSafe(future).catch_unwind().await {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                warn!("event=connection_error peer={peer_addr} error={err:#}");
            }
            Err(payload) => {
                error!(
                    "event=connection_panic peer={peer_addr} panic={:?}",
                    panic_payload_message(payload.as_ref())
                );
            }
        }
    })
}

/// What an authenticated client's sessions run as.
struct Login {
    username: String,
    home_dir: PathBuf,
    shell: PathBuf,
    /// The executor keeps to them. They are here for an earlier answer.
    limits: Limits,
    executor: ExecutorClient,
}

struct AppState {
    config: AppConfig,
    host_keys: Vec<PrivateKey>,
    host_certificates: Vec<ssh_key::Certificate>,
    executor: ExecutorClient,
    /// The login of the daemon's own user, if that is the only one.
    own_login: Option<Arc<Login>>,
    authorized_keys: AuthorizedKeysStore,
    admission: AdmissionController,
    log_limiter: LogLimiter,
    metrics: ServerMetrics,
    /// Those that can go on after their connection.
    sessions: Sessions,
}

impl AppState {
    fn bootstrap(config: AppConfig, executor_program: Option<OsString>) -> Result<Self> {
        let home_dir = dirs::home_dir().context("unable to determine home directory")?;
        let host_keys = load_host_keys(&config.host_keys, config.required_rsa_size)?;
        let host_certificates = load_host_certificates(&config.host_certificates, &host_keys);
        let daemon_username = daemon_username()?;
        #[cfg(unix)]
        let accounts = config.accounts.clone();
        #[cfg(not(unix))]
        let accounts: Option<()> = None;
        let authorized_keys = if accounts.is_some() {
            AuthorizedKeysStore::empty_missing(
                config.authorized_keys_file.clone(),
                config.authorized_keys_max_size,
                config.authorized_keys_max_entries,
                config.authorized_keys_reload_interval,
            )
        } else if config.authorized_keys_file.exists() {
            AuthorizedKeysStore::load(
                config.authorized_keys_file.clone(),
                config.authorized_keys_max_size,
                config.authorized_keys_max_entries,
                config.authorized_keys_reload_interval,
            )?
        } else {
            warn!(
                "authorized keys file {} does not exist yet; all public-key auth will be rejected until it is created",
                config.authorized_keys_file.display()
            );
            AuthorizedKeysStore::empty_missing(
                config.authorized_keys_file.clone(),
                config.authorized_keys_max_size,
                config.authorized_keys_max_entries,
                config.authorized_keys_reload_interval,
            )
        };

        let authorized_keys_status = authorized_keys.status();
        if matches!(
            authorized_keys_status.last_reload_status,
            AuthorizedKeysReloadStatus::Missing
        ) {
            debug!(
                "authorized keys file {} will be polled for creation every {:?}",
                config.authorized_keys_file.display(),
                config.authorized_keys_reload_interval
            );
        }

        if authorized_keys_status.ignored_entries > 0 {
            warn!(
                "ignoring {} authorized_keys entr{} with unsupported options in {}; narrowd accepts only plain key lines",
                authorized_keys_status.ignored_entries,
                if authorized_keys_status.ignored_entries == 1 {
                    "y"
                } else {
                    "ies"
                },
                config.authorized_keys_file.display()
            );
        }

        let executor = ExecutorClient::spawn(
            config.shell.clone(),
            config.exec_mode,
            home_dir.clone(),
            config.limits(),
            executor_program,
        )?;
        #[cfg(unix)]
        if let Some(accounts) = &accounts {
            let mut accounts = accounts.clone();
            accounts.limits = config.limits();
            executor.manage_accounts(accounts)?;
        }
        let own_login = accounts.is_none().then(|| {
            Arc::new(Login {
                username: daemon_username,
                home_dir,
                shell: config.shell.clone(),
                limits: config.limits(),
                executor: executor.clone(),
            })
        });

        Ok(Self {
            admission: AdmissionController::new(AdmissionConfig::from_app_config(&config)),
            log_limiter: LogLimiter::new(Duration::from_secs(30), 4096),
            metrics: ServerMetrics::new(4096),
            sessions: Sessions::default(),
            config,
            host_keys,
            host_certificates,
            executor,
            own_login,
            authorized_keys,
        })
    }

    fn manages_accounts(&self) -> bool {
        self.own_login.is_none()
    }

    fn is_authorized(&self, offered_key: &ssh_key::PublicKey) -> Result<bool> {
        if let Some(event) = self.authorized_keys.refresh_if_due()? {
            self.log_authorized_keys_reload(event);
        }

        self.authorized_keys.contains(offered_key)
    }

    fn log_authorized_keys_reload(&self, event: AuthorizedKeysReloadEvent) {
        match event {
            AuthorizedKeysReloadEvent::Loaded {
                generation,
                ignored_entries,
            } => {
                if ignored_entries == 0 {
                    info!(
                        "event=authorized_keys_reload result=success path={} generation={}",
                        self.config.authorized_keys_file.display(),
                        generation
                    );
                } else {
                    warn!(
                        "event=authorized_keys_reload result=success path={} generation={} ignored_entries={} message=\"ignored entr{} with unsupported options\"",
                        self.config.authorized_keys_file.display(),
                        generation,
                        ignored_entries,
                        if ignored_entries == 1 { "y" } else { "ies" }
                    );
                }
                self.metrics.record_cache_reload_success();
            }
            AuthorizedKeysReloadEvent::Missing => {
                self.metrics.record_cache_reload_failure();
                self.warn_limited(
                    None,
                    "authorized-keys-missing",
                    format!(
                        "event=authorized_keys_reload result=missing path={} message=\"keeping the last known-good in-memory cache\"",
                        self.config.authorized_keys_file.display()
                    ),
                );
            }
            AuthorizedKeysReloadEvent::Failed(message) => {
                self.metrics.record_cache_reload_failure();
                self.warn_limited(
                    None,
                    "authorized-keys-reload-failed",
                    format!(
                        "event=authorized_keys_reload result=failure path={} message=\"keeping the last known-good in-memory cache\" error={message:?}",
                        self.config.authorized_keys_file.display(),
                    ),
                );
            }
        }
    }

    /// Every penalty is logged, for an audit.
    fn penalise(&self, peer: SocketAddr, reason: PenaltyReason) {
        if let Some(penalty) = self.admission.penalise(peer.ip(), reason) {
            self.metrics.record_penalty();
            warn!(
                "event=penalty source={} reason={reason} seconds={} failures={}",
                penalty.source,
                penalty.duration.as_secs_f64(),
                penalty.failures
            );
        }
    }

    /// Anybody can send a packet from any address, so those without effect are logged
    /// seldom and not for each address.
    fn log_knock(&self, knock: Knock) {
        match knock {
            Knock::Opened { source, key } => info!(
                "event=knock source={source} key={key} seconds={}",
                self.config.knock_open_time.as_secs_f64()
            ),
            Knock::Refused { source, reason } => self.warn_limited(
                None,
                "knock-refused",
                format!("event=knock_refused source={source} reason={reason:?}"),
            ),
            Knock::Failed(err) => self.warn_limited(
                None,
                "knock-failed",
                format!("event=knock_failed error={err}"),
            ),
        }
    }

    fn warn_limited(&self, peer: Option<SocketAddr>, category: &'static str, message: String) {
        let decision = self.log_limiter.check(LogKey {
            peer_ip: peer.map(|peer| peer.ip()),
            category,
        });

        if let LogDecision::Emit { suppressed } = decision {
            if suppressed == 0 {
                warn!("{message}");
            } else {
                warn!(
                    "{message}; suppressed {suppressed} similar messages in the last {:?}",
                    self.log_limiter.window()
                );
            }
        }
    }
}

/// What a connection did up to its login.
#[derive(Default)]
struct PreauthOutcome {
    authenticated: Arc<AtomicBool>,
    authentication_failed: AtomicBool,
}

struct PreauthContext {
    admission_guard: Option<AdmissionGuard>,
    auth_success_tx: Option<oneshot::Sender<()>>,
    outcome: Arc<PreauthOutcome>,
    metrics: ServerMetrics,
}

impl PreauthContext {
    fn new(
        admission_guard: AdmissionGuard,
        auth_success_tx: oneshot::Sender<()>,
        outcome: Arc<PreauthOutcome>,
        metrics: ServerMetrics,
    ) -> Self {
        metrics.preauth_connection_opened();
        Self {
            admission_guard: Some(admission_guard),
            auth_success_tx: Some(auth_success_tx),
            outcome,
            metrics,
        }
    }

    fn mark_authenticated(&mut self) {
        self.outcome.authenticated.store(true, Ordering::Relaxed);

        if let Some(guard) = self.admission_guard.take() {
            guard.mark_authenticated();
            self.metrics.preauth_connection_closed();
        }

        if let Some(tx) = self.auth_success_tx.take() {
            let _ = tx.send(());
        }
    }
}

impl Drop for PreauthContext {
    fn drop(&mut self) {
        if self.admission_guard.take().is_some() {
            self.metrics.preauth_connection_closed();
        }
    }
}

struct PreauthTimedStream<S> {
    inner: S,
    login_grace_deadline: TokioInstant,
    kex_start_timeout: Duration,
    kex_start_deadline: Option<TokioInstant>,
    kex_started: bool,
    client_banner_complete: bool,
    client_banner_len: usize,
    authenticated: Arc<AtomicBool>,
    timer: Pin<Box<Sleep>>,
}

impl<S> PreauthTimedStream<S> {
    fn new(
        inner: S,
        login_grace_deadline: TokioInstant,
        kex_start_timeout: Duration,
        authenticated: Arc<AtomicBool>,
    ) -> Self {
        Self {
            inner,
            login_grace_deadline,
            kex_start_timeout,
            kex_start_deadline: None,
            kex_started: false,
            client_banner_complete: false,
            client_banner_len: 0,
            authenticated,
            timer: Box::pin(tokio::time::sleep_until(login_grace_deadline)),
        }
    }

    fn is_authenticated(&self) -> bool {
        self.authenticated.load(Ordering::Relaxed)
    }

    fn login_grace_timeout_error() -> IoError {
        IoError::new(
            ErrorKind::TimedOut,
            "login grace time exceeded before authentication completed",
        )
    }

    fn kex_start_timeout_error() -> IoError {
        IoError::new(
            ErrorKind::TimedOut,
            "key exchange did not start before the configured timeout elapsed",
        )
    }

    fn current_deadline(&self) -> TokioInstant {
        match self.kex_start_deadline {
            Some(deadline) if !self.kex_started => deadline.min(self.login_grace_deadline),
            _ => self.login_grace_deadline,
        }
    }

    fn reset_timer(&mut self) {
        let deadline = self.current_deadline();
        self.timer.as_mut().reset(deadline);
    }

    fn check_timeout(&self, now: TokioInstant) -> Option<IoError> {
        if self.is_authenticated() {
            return None;
        }

        if now >= self.login_grace_deadline {
            return Some(Self::login_grace_timeout_error());
        }

        if let Some(deadline) = self.kex_start_deadline
            && !self.kex_started
            && now >= deadline
        {
            return Some(Self::kex_start_timeout_error());
        }

        None
    }

    fn note_client_bytes(&mut self, bytes: &[u8]) {
        if self.is_authenticated() || bytes.is_empty() {
            return;
        }

        if !self.client_banner_complete {
            for byte in bytes {
                self.client_banner_len = self.client_banner_len.saturating_add(1);
                if *byte == b'\n' {
                    self.client_banner_complete = true;
                    self.kex_start_deadline = Some(TokioInstant::now() + self.kex_start_timeout);
                    self.reset_timer();
                    break;
                }
            }
            return;
        }

        if !self.kex_started {
            self.kex_started = true;
            self.kex_start_deadline = None;
            self.reset_timer();
        }
    }

    fn poll_deadline(&mut self, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if let Some(err) = self.check_timeout(TokioInstant::now()) {
            return Poll::Ready(Err(err));
        }

        match self.timer.as_mut().poll(cx) {
            Poll::Ready(()) => Poll::Ready(Err(self
                .check_timeout(TokioInstant::now())
                .unwrap_or_else(Self::login_grace_timeout_error))),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<S> AsyncRead for PreauthTimedStream<S>
where
    S: AsyncRead + Unpin,
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.is_authenticated() {
            return Pin::new(&mut self.inner).poll_read(cx, buf);
        }

        if let Some(err) = self.check_timeout(TokioInstant::now()) {
            return Poll::Ready(Err(err));
        }

        let filled_before = buf.filled().len();
        match Pin::new(&mut self.inner).poll_read(cx, buf) {
            Poll::Ready(Ok(())) => {
                let filled_after = buf.filled().len();
                if filled_after > filled_before {
                    self.note_client_bytes(&buf.filled()[filled_before..filled_after]);
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
            Poll::Pending => self.poll_deadline(cx),
        }
    }
}

impl<S> AsyncWrite for PreauthTimedStream<S>
where
    S: AsyncWrite + Unpin,
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.is_authenticated() {
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        if let Some(err) = self.check_timeout(TokioInstant::now()) {
            return Poll::Ready(Err(err));
        }

        match Pin::new(&mut self.inner).poll_write(cx, buf) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => match self.poll_deadline(cx) {
                Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
                Poll::Ready(Ok(())) => Poll::Ready(Ok(0)),
                Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<std::io::Result<()>> {
        if self.is_authenticated() {
            return Pin::new(&mut self.inner).poll_flush(cx);
        }

        if let Some(err) = self.check_timeout(TokioInstant::now()) {
            return Poll::Ready(Err(err));
        }

        match Pin::new(&mut self.inner).poll_flush(cx) {
            Poll::Ready(result) => Poll::Ready(result),
            Poll::Pending => self.poll_deadline(cx),
        }
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut TaskContext<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn serve_connection(
    state: Arc<AppState>,
    ssh_config: Arc<server::Config>,
    socket: TcpStream,
    peer_addr: SocketAddr,
) -> Result<()> {
    let admission_guard = match state.admission.try_acquire(peer_addr.ip()) {
        Ok(guard) => guard,
        Err(reason) => {
            state.metrics.record_rejected_connection(reason.category());
            state.warn_limited(
                Some(peer_addr),
                reason.category(),
                format!(
                    "event=connection_rejected peer={peer_addr} reason={:?}",
                    reason
                ),
            );
            return Ok(());
        }
    };

    let outcome = Arc::new(PreauthOutcome::default());
    let result = AssertUnwindSafe(drive_connection(
        &state,
        ssh_config,
        socket,
        peer_addr,
        admission_guard,
        Arc::clone(&outcome),
    ))
    .catch_unwind()
    .await;
    // One penalty for a connection, whatever number of keys it tried. A client
    // that only looks at the port and leaves gets none.
    if !outcome.authenticated.load(Ordering::Relaxed) {
        let reason = if outcome.authentication_failed.load(Ordering::Relaxed) {
            Some(PenaltyReason::AuthenticationFailed)
        } else {
            match &result {
                Ok((_, reason)) => *reason,
                Err(_) => Some(PenaltyReason::ProtocolError),
            }
        };
        if let Some(reason) = reason {
            state.penalise(peer_addr, reason);
        }
    }
    match result {
        Ok((result, _)) => result,
        Err(panic) => std::panic::resume_unwind(panic),
    }
}

/// Count and log how a connection failed before its login.
fn preauth_failure(
    state: &AppState,
    peer_addr: SocketAddr,
    err: &anyhow::Error,
) -> Option<PenaltyReason> {
    if let Some((kind, elapsed_ms)) = preauth_timeout_details(&state.config, err) {
        state.metrics.record_rejected_connection(kind);
        state.metrics.record_preauth_timeout();
        state.warn_limited(
            Some(peer_addr),
            kind,
            format!("event=preauth_timeout peer={peer_addr} kind={kind} elapsed_ms={elapsed_ms}"),
        );
        Some(PenaltyReason::GraceExceeded)
    } else if is_malformed_connection_error(err) {
        state
            .metrics
            .record_rejected_connection("malformed-disconnect");
        state.metrics.record_malformed_disconnect();
        Some(PenaltyReason::ProtocolError)
    } else {
        None
    }
}

async fn drive_connection(
    state: &Arc<AppState>,
    ssh_config: Arc<server::Config>,
    socket: TcpStream,
    peer_addr: SocketAddr,
    admission_guard: AdmissionGuard,
    outcome: Arc<PreauthOutcome>,
) -> (Result<()>, Option<PenaltyReason>) {
    if ssh_config.nodelay
        && let Err(err) = socket.set_nodelay(true)
    {
        warn!("failed to enable TCP_NODELAY for {peer_addr}: {err}");
    }

    let accepted_at = TokioInstant::now();
    let login_deadline = accepted_at + state.config.login_grace_time;
    let (auth_success_tx, mut auth_success_rx) = oneshot::channel();
    let authenticated = Arc::clone(&outcome.authenticated);
    let handler = ClientHandler::new(
        Arc::clone(state),
        Some(peer_addr),
        socket.local_addr().ok(),
        PreauthContext::new(
            admission_guard,
            auth_success_tx,
            outcome,
            state.metrics.clone(),
        ),
    );
    let stream = PreauthTimedStream::new(
        socket,
        login_deadline,
        state.config.kex_start_timeout,
        authenticated,
    );

    let running = match timeout(
        state.config.client_banner_timeout,
        server::run_stream(ssh_config, stream, handler),
    )
    .await
    {
        Ok(Ok(session)) => session,
        Ok(Err(err)) => {
            let reason = preauth_failure(state, peer_addr, &err);
            if reason.is_none() {
                debug!("SSH setup from {peer_addr} failed before authentication: {err:#}");
            }
            return (Ok(()), reason);
        }
        Err(_) => {
            state.metrics.record_rejected_connection("banner-timeout");
            state.metrics.record_preauth_timeout();
            state.warn_limited(
                Some(peer_addr),
                "banner-timeout",
                format!(
                    "event=preauth_timeout peer={peer_addr} kind=banner elapsed_ms={}",
                    state.config.client_banner_timeout.as_millis()
                ),
            );
            return (Ok(()), Some(PenaltyReason::GraceExceeded));
        }
    };

    tokio::pin!(running);

    tokio::select! {
        // Without a login the sender is dropped, and only the other arm counts.
        Ok(()) = &mut auth_success_rx => {
            info!(
                "authentication completed for {peer_addr} in {:?}",
                accepted_at.elapsed()
            );
            (running.await, None)
        }
        result = &mut running => {
            let reason = result
                .as_ref()
                .err()
                .and_then(|err| preauth_failure(state, peer_addr, err));
            (result, reason)
        }
    }
}

#[derive(Debug, Eq, Hash, PartialEq)]
struct ForwardKey {
    address: String,
    port: u32,
}

struct RemoteForwardHandle {
    token: u64,
}

struct PendingChannel {
    channel: Channel<Msg>,
    pty: Option<PtyRequest>,
    env: BTreeMap<String, String>,
    resume: Option<Wish>,
    /// The client offers its agent to what runs here.
    agent: bool,
}

#[derive(Clone)]
struct PtyRequest {
    term: String,
    size: PtySize,
    modes: Vec<(u8, u32)>,
}

struct ClientHandler {
    state: Arc<AppState>,
    login: Option<Arc<Login>>,
    /// The user whose signature was verified last.
    accepted_user: Option<String>,
    /// What that user signed, for the executor to verify again.
    #[cfg(unix)]
    proof: Option<crate::executor::LoginProof>,
    peer: Option<SocketAddr>,
    /// The daemon's end of the connection.
    local: Option<SocketAddr>,
    preauth: PreauthContext,
    pending_channels: HashMap<ChannelId, PendingChannel>,
    remote_forwards: HashMap<ForwardKey, RemoteForwardHandle>,
    agent: Option<Arc<AgentLink>>,
}

/// The way from this login's processes to the agent of its client. It lasts as long
/// as the connection, or as a session that outlives that.
pub(crate) struct AgentLink {
    token: u64,
    executor: ExecutorClient,
}

impl AgentLink {
    pub(crate) fn redirect(&self, client: server::Handle) {
        self.executor.redirect_agent(self.token, client);
    }
}

impl Drop for AgentLink {
    fn drop(&mut self) {
        let (token, executor) = (self.token, self.executor.clone());
        // Without a runtime the daemon is about to end, and its helpers with it.
        if let Ok(runtime) = tokio::runtime::Handle::try_current() {
            runtime.spawn(async move { executor.cancel_agent(token).await });
        }
    }
}

impl ClientHandler {
    fn new(
        state: Arc<AppState>,
        peer: Option<SocketAddr>,
        local: Option<SocketAddr>,
        preauth: PreauthContext,
    ) -> Self {
        Self {
            login: state.own_login.clone(),
            accepted_user: None,
            #[cfg(unix)]
            proof: None,
            state,
            peer,
            local,
            preauth,
            pending_channels: HashMap::new(),
            remote_forwards: HashMap::new(),
            agent: None,
        }
    }

    fn login(&self) -> Result<Arc<Login>> {
        self.login
            .clone()
            .ok_or_else(|| anyhow!("a request before the login"))
    }

    /// `certificate` is the one that the client offers its key with.
    async fn authorize_key(
        &mut self,
        user: &str,
        public_key: &ssh_key::PublicKey,
        certificate: Option<&ssh_key::Certificate>,
    ) -> Result<Auth> {
        if let Some(own) = &self.state.own_login
            && !login_user_matches_daemon(user, &own.username)
        {
            self.record_auth_failure(
                "auth-reject-username",
                "requested login user is not permitted",
            );
            return Ok(Auth::reject());
        }

        if !is_user_key_algorithm_allowed(&public_key.algorithm()) {
            self.record_auth_failure(
                "auth-reject-key-algorithm",
                &format!(
                    "unsupported public key algorithm {:?}",
                    public_key.algorithm()
                ),
            );
            return Ok(Auth::reject());
        }

        if is_short_rsa_key(public_key.key_data(), self.state.config.required_rsa_size) {
            self.record_auth_failure(
                "auth-reject-key-size",
                "the RSA key is shorter than RequiredRSASize",
            );
            return Ok(Auth::reject());
        }

        #[cfg(unix)]
        if self.state.manages_accounts() {
            let key = match certificate {
                Some(certificate) => certificate.to_bytes(),
                None => public_key.to_bytes(),
            }
            .context("unusable public key")?;
            let peer = self.peer.context("a client without an address")?.ip();
            if let Some(reason) = self.state.executor.check_key(user, peer, key).await? {
                self.record_auth_failure(
                    "auth-reject-account",
                    &format!(
                        "user {}: {reason}",
                        user.chars().take(64).collect::<String>().escape_debug()
                    ),
                );
                return Ok(Auth::reject());
            }
            info!(
                "event=auth_accepted peer={} user={user} authentication=public_key",
                peer_label(self.peer)
            );
            return Ok(Auth::Accept);
        }

        if certificate.is_some() {
            self.record_auth_failure(
                "auth-reject-certificate",
                "certificates are for a daemon that runs as root",
            );
            return Ok(Auth::reject());
        }

        if self.state.is_authorized(public_key)? {
            info!(
                "event=auth_accepted peer={} authentication=public_key",
                peer_label(self.peer)
            );
            Ok(Auth::Accept)
        } else {
            self.record_auth_failure(
                "auth-reject-unknown-key",
                "public key not present in authorized_keys cache",
            );
            Ok(Auth::reject())
        }
    }

    fn channel_mut(&mut self, channel: ChannelId) -> Result<&mut PendingChannel> {
        self.pending_channels
            .get_mut(&channel)
            .ok_or_else(|| anyhow!("unknown channel {channel:?}"))
    }

    fn take_channel(&mut self, channel: ChannelId) -> Result<PendingChannel> {
        self.pending_channels
            .remove(&channel)
            .ok_or_else(|| anyhow!("unknown channel {channel:?}"))
    }

    fn record_auth_failure(&self, category: &'static str, reason: &str) {
        self.preauth
            .outcome
            .authentication_failed
            .store(true, Ordering::Relaxed);
        self.state
            .metrics
            .record_auth_failure(self.peer.map(|peer| peer.ip()));
        self.state.warn_limited(
            self.peer,
            category,
            auth_rejection_log_message(self.peer, category, reason),
        );
    }
}

fn auth_rejection_log_message(
    peer: Option<SocketAddr>,
    category: &'static str,
    reason: &str,
) -> String {
    format!(
        "event=auth_rejected peer={} category={category} reason={reason:?}",
        peer_label(peer),
    )
}

impl Drop for ClientHandler {
    fn drop(&mut self) {
        let Some(executor) = self.login.as_ref().map(|login| login.executor.clone()) else {
            return;
        };
        for (_, remote_forward) in self.remote_forwards.drain() {
            let executor = executor.clone();
            tokio::spawn(async move {
                if let Err(err) = executor.cancel_remote_forward(remote_forward.token).await {
                    debug!("failed to cancel remote forward during session drop: {err:#}");
                }
            });
        }
    }
}

impl server::Handler for ClientHandler {
    type Error = anyhow::Error;

    async fn auth_publickey_offered(
        &mut self,
        user: &str,
        offer: PublicKeyOffer<'_>,
    ) -> Result<Auth, Self::Error> {
        self.authorize_key(user, offer.public_key, None).await
    }

    async fn auth_openssh_certificate_offered(
        &mut self,
        user: &str,
        certificate: &ssh_key::Certificate,
    ) -> Result<Auth, Self::Error> {
        let key = ssh_key::PublicKey::new(certificate.public_key().clone(), "");
        self.authorize_key(user, &key, Some(certificate)).await
    }

    #[cfg(unix)]
    async fn auth_publickey_proof(
        &mut self,
        session_id: &[u8],
        request: &[u8],
        signature: &[u8],
    ) -> Result<(), Self::Error> {
        self.proof = self
            .state
            .manages_accounts()
            .then(|| crate::executor::LoginProof {
                session_id: session_id.to_vec(),
                request: request.to_vec(),
                signature: signature.to_vec(),
            });
        Ok(())
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        let auth = self.authorize_key(user, key.public_key, None).await?;
        self.accepted_user = matches!(auth, Auth::Accept).then(|| user.to_string());
        Ok(auth)
    }

    async fn auth_openssh_certificate(
        &mut self,
        user: &str,
        certificate: &ssh_key::Certificate,
    ) -> Result<Auth, Self::Error> {
        let auth = self
            .auth_openssh_certificate_offered(user, certificate)
            .await?;
        self.accepted_user = matches!(auth, Auth::Accept).then(|| user.to_string());
        Ok(auth)
    }

    async fn auth_password(&mut self, _user: &str, _password: &str) -> Result<Auth, Self::Error> {
        self.record_auth_failure(
            "auth-reject-password",
            "password authentication is disabled",
        );
        Ok(Auth::reject())
    }

    async fn auth_succeeded(&mut self, _session: &mut Session) -> Result<(), Self::Error> {
        #[cfg(unix)]
        if self.login.is_none() {
            let username = self
                .accepted_user
                .take()
                .context("a login without a verified user")?;
            let proof = self.proof.take().context("a login without a signature")?;
            let peer = self.peer.context("a client without an address")?.ip();
            let opened = self
                .state
                .executor
                .open_login(&username, peer, proof)
                .await?;
            self.login = Some(Arc::new(Login {
                username,
                home_dir: opened.home_dir,
                shell: opened.shell,
                limits: opened.limits,
                executor: opened.executor,
            }));
        }
        self.preauth.mark_authenticated();
        info!("event=auth_success peer={}", peer_label(self.peer));
        Ok(())
    }

    async fn channel_open_session(
        &mut self,
        channel: Channel<Msg>,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        info!(
            "opened session channel {:?} from {}",
            channel.id(),
            peer_label(self.peer)
        );
        self.pending_channels.insert(
            channel.id(),
            PendingChannel {
                channel,
                pty: None,
                env: connection_env(self.peer, self.local),
                resume: None,
                agent: false,
            },
        );
        reply.accept().await;
        Ok(())
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        originator_address: &str,
        originator_port: u32,
        reply: server::ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let Some(port) = u16::try_from(port_to_connect).ok() else {
            warn!("direct-tcpip denied due to invalid target port {port_to_connect}");
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };

        let login = self.login()?;
        if let Err(err) = login.limits.check_open(host_to_connect, port) {
            warn!("direct-tcpip denied: {err:#}");
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }

        match login
            .executor
            .connect_tcp(host_to_connect.to_string(), port)
            .await
        {
            Ok(stream) => {
                info!(
                    "direct-tcpip {}:{} from {}:{} on channel {:?}",
                    host_to_connect,
                    port_to_connect,
                    originator_address,
                    originator_port,
                    channel.id()
                );
                reply.accept().await;
                tokio::spawn(async move {
                    if let Err(err) = proxy_stream(channel.into_stream(), stream).await {
                        debug!("direct-tcpip proxy ended: {err:#}");
                    }
                });
                Ok(())
            }
            Err(err) => {
                warn!(
                    "direct-tcpip connect {}:{} failed: {err:#}",
                    host_to_connect, port_to_connect
                );
                reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
                Ok(())
            }
        }
    }

    async fn env_request(
        &mut self,
        channel: ChannelId,
        variable_name: &str,
        variable_value: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if variable_name == resume::VARIABLE {
            let login = self.login()?;
            let wish = Wish::parse(variable_value).filter(|wish| {
                !self.state.config.session_resume_time.is_zero()
                    && !login.limits.only_sftp()
                    && self
                        .state
                        .sessions
                        .grants(&login.username, &login.limits, wish)
            });
            if wish.is_some() {
                self.channel_mut(channel)?.resume = wish;
                session.channel_success(channel)?;
            } else {
                session.channel_failure(channel)?;
            }
            return Ok(());
        }

        if !is_env_allowed(variable_name) {
            warn!("rejected env {variable_name} on channel {channel:?}");
            session.channel_failure(channel)?;
            return Ok(());
        }

        self.channel_mut(channel)?
            .env
            .insert(variable_name.to_string(), variable_value.to_string());
        session.channel_success(channel)?;
        Ok(())
    }

    async fn pty_request(
        &mut self,
        channel: ChannelId,
        term: &str,
        col_width: u32,
        row_height: u32,
        pix_width: u32,
        pix_height: u32,
        modes: &[(russh::Pty, u32)],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.login()?.limits.tty {
            session.channel_failure(channel)?;
            return Ok(());
        }

        self.channel_mut(channel)?.pty = Some(PtyRequest {
            term: term.to_string(),
            size: PtySize {
                rows: clamp_dimension(row_height),
                cols: clamp_dimension(col_width),
                pixel_width: clamp_dimension(pix_width),
                pixel_height: clamp_dimension(pix_height),
            },
            modes: modes
                .iter()
                .map(|(code, value)| (*code as u8, *value))
                .collect(),
        });
        session.channel_success(channel)?;
        Ok(())
    }

    async fn agent_request(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let is_allowed = self.login()?.limits.agent;
        self.channel_mut(channel)?.agent = is_allowed;
        Ok(is_allowed)
    }

    async fn shell_request(
        &mut self,
        channel: ChannelId,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        let pending = self.take_channel(channel)?;
        match self.launch_shell(pending, session.handle()).await {
            Ok(()) => {
                session.channel_success(channel)?;
            }
            Err(err) => {
                error!("failed to start shell on channel {channel:?}: {err:#}");
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn exec_request(
        &mut self,
        channel: ChannelId,
        data: &[u8],
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if !self.login()?.limits.allows_exec() {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let pending = self.take_channel(channel)?;
        let command = String::from_utf8_lossy(data).to_string();
        match self.launch_exec(pending, command, session.handle()).await {
            Ok(()) => {
                session.channel_success(channel)?;
            }
            Err(err) => {
                error!("failed to start exec on channel {channel:?}: {err:#}");
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn subsystem_request(
        &mut self,
        channel: ChannelId,
        name: &str,
        session: &mut Session,
    ) -> Result<(), Self::Error> {
        if let Some(order) = name.strip_prefix(SESSIONS_SUBSYSTEM) {
            let login = self.login()?;
            // A login for one command has no say about the others.
            if login.limits.command.is_some() || !login.limits.allows_exec() {
                session.channel_failure(channel)?;
                return Ok(());
            }
            let channel = self.take_channel(channel)?.channel;
            session.channel_success(channel.id())?;
            let sessions = self.state.sessions.clone();
            let order = order.trim().to_string();
            tokio::spawn(async move {
                if let Err(err) =
                    manage_sessions(&sessions, &login.username, &order, &channel).await
                {
                    debug!("no answer about sessions: {err:#}");
                }
            });
            return Ok(());
        }

        if name != "sftp" || !self.login()?.limits.sftp {
            session.channel_failure(channel)?;
            return Ok(());
        }

        let pending = self.take_channel(channel)?;
        match self.launch_subsystem(pending, session.handle()).await {
            Ok(()) => {
                session.channel_success(channel)?;
            }
            Err(err) => {
                error!("failed to start sftp on channel {channel:?}: {err:#}");
                session.channel_failure(channel)?;
            }
        }
        Ok(())
    }

    async fn channel_close(
        &mut self,
        channel: ChannelId,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        self.pending_channels.remove(&channel);
        Ok(())
    }

    async fn tcpip_forward(
        &mut self,
        address: &str,
        port: &mut u32,
        session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let requested_port = u16::try_from(*port).context("invalid tcpip-forward port")?;
        let login = self.login()?;
        let bind_host = match login.limits.listen_address(address, requested_port) {
            Ok(bind_host) => bind_host,
            Err(err) => {
                warn!("tcpip-forward denied: {err:#}");
                return Ok(false);
            }
        };
        // The client finds its forward by the address it sent.
        let connected_address = address.to_string();
        let key = ForwardKey {
            address: address.to_string(),
            port: u32::from(requested_port),
        };

        if self.remote_forwards.contains_key(&key) {
            warn!(
                "duplicate tcpip-forward request for {}:{}",
                key.address, key.port
            );
            return Ok(false);
        }

        // The executor picks the address to listen on by the same limits.
        match login
            .executor
            .start_remote_forward(
                session.handle(),
                connected_address.clone(),
                address.to_string(),
                requested_port,
            )
            .await
        {
            Ok(remote_forward) => {
                *port = remote_forward.bound_port;
                info!(
                    "accepted remote forward {}:{} (bound by executor on {}:{})",
                    connected_address, *port, bind_host, remote_forward.bound_port
                );
                self.remote_forwards.insert(
                    ForwardKey {
                        address: address.to_string(),
                        port: *port,
                    },
                    RemoteForwardHandle {
                        token: remote_forward.token,
                    },
                );
                Ok(true)
            }
            Err(err) => {
                warn!(
                    "failed to bind remote forward {}:{}: {err:#}",
                    bind_host, requested_port
                );
                Ok(false)
            }
        }
    }

    async fn cancel_tcpip_forward(
        &mut self,
        address: &str,
        port: u32,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        let key = ForwardKey {
            address: address.to_string(),
            port,
        };

        if let Some(remote_forward) = self.remote_forwards.remove(&key) {
            self.login()?
                .executor
                .cancel_remote_forward(remote_forward.token)
                .await?;
            info!("cancelled remote forward {}:{}", address, port);
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

/// Lists the user's sessions. With ` end NUMBER` behind it, it ends one.
const SESSIONS_SUBSYSTEM: &str = "sessions@stormssh";

async fn manage_sessions(
    sessions: &Sessions,
    user: &str,
    order: &str,
    channel: &Channel<Msg>,
) -> Result<()> {
    let status = if order.is_empty() {
        channel.data_bytes(sessions.list(user)).await?;
        0
    } else {
        let id = order.strip_prefix("end ").and_then(|id| id.parse().ok());
        match id {
            Some(id) if sessions.end(user, id).await => 0,
            _ => 1,
        }
    };
    channel.exit_status(status).await?;
    channel.eof().await?;
    channel.close().await?;
    Ok(())
}

impl ClientHandler {
    async fn launch_shell(
        &mut self,
        pending: PendingChannel,
        client: server::Handle,
    ) -> Result<()> {
        if self.login()?.limits.only_sftp() {
            return self.launch_sftp(pending).await;
        }
        self.launch_process(pending, None, client).await
    }

    async fn launch_exec(
        &mut self,
        pending: PendingChannel,
        command: String,
        client: server::Handle,
    ) -> Result<()> {
        if self.login()?.limits.only_sftp() {
            return self.launch_sftp(pending).await;
        }
        self.launch_process(pending, Some(command), client).await
    }

    async fn launch_subsystem(
        &mut self,
        pending: PendingChannel,
        client: server::Handle,
    ) -> Result<()> {
        let limits = &self.login()?.limits;
        if limits.command.is_some() && !limits.only_sftp() {
            // The executor puts the forced command in the place of this one.
            return self
                .launch_process(pending, Some(INTERNAL_SFTP.to_string()), client)
                .await;
        }
        self.launch_sftp(pending).await
    }

    async fn launch_sftp(&self, pending: PendingChannel) -> Result<()> {
        let stream = self.login()?.executor.start_sftp().await?;
        tokio::spawn(async move {
            if let Err(err) = bridge_sftp_channel(pending.channel, stream).await {
                debug!("sftp proxy ended: {err:#}");
            }
        });
        Ok(())
    }

    /// The socket for the agent, which all channels of the connection share.
    async fn agent_link(&mut self, client: server::Handle) -> Option<Arc<AgentLink>> {
        if self.agent.is_none() {
            let executor = self.login().ok()?.executor.clone();
            match executor.start_agent(client).await {
                Ok(token) => self.agent = Some(Arc::new(AgentLink { token, executor })),
                Err(err) => warn!("no socket for the client's agent: {err:#}"),
            }
        }
        self.agent.clone()
    }

    async fn launch_process(
        &mut self,
        pending: PendingChannel,
        command: Option<String>,
        client: server::Handle,
    ) -> Result<()> {
        let login = self.login()?;
        let (user, limits) = (&login.username, &login.limits);
        let peer = peer_label(self.peer);
        let token = match pending.resume {
            Some(Wish::Attach(token, received)) => {
                let place = (token, received);
                let sessions = &self.state.sessions;
                if !sessions
                    .attach(
                        user,
                        limits,
                        place,
                        pending.channel,
                        peer,
                        pending.agent.then_some(client),
                    )
                    .await
                {
                    anyhow::bail!("the session is gone, or its output is");
                }
                return Ok(());
            }
            Some(Wish::Start(token)) => Some(token),
            None => None,
        };
        let agent = if pending.agent {
            self.agent_link(client).await
        } else {
            None
        };
        let request = ProcessRequest {
            pty: pending.pty.as_ref().map(to_executor_pty_request),
            env: build_child_env(
                &login,
                &pending.env,
                pending.pty.as_ref().map(|pty| pty.term.as_str()),
            ),
            command: command.clone(),
            agent: agent.as_ref().map(|agent| agent.token),
        };
        let stream = login.executor.start_process(request).await?;
        let Some(token) = token else {
            tokio::spawn(async move {
                if let Err(err) = bridge_process_channel(pending.channel, stream).await {
                    debug!("process channel bridge ended: {err:#}");
                }
            });
            return Ok(());
        };
        let (inputs, outputs) = process_queues(stream);
        let program = Program {
            inputs,
            outputs,
            command,
            time: self.state.config.session_resume_time,
            agent,
            _login: login.clone(),
        };
        self.state
            .sessions
            .start(user, limits, token, pending.channel, peer, program);
        Ok(())
    }
}

/// The program's input and output, for a session that has to choose between them.
fn process_queues(
    stream: ServiceStream,
) -> (mpsc::Sender<ProcessInput>, mpsc::Receiver<ProcessOutput>) {
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);
    let (inputs, mut next_input) = mpsc::channel(8);
    let (output, outputs) = mpsc::channel(8);
    tokio::spawn(async move {
        while let Some(message) = next_input.recv().await {
            if send_process_message(&mut stream_write, &message)
                .await
                .is_err()
            {
                break;
            }
        }
        let _ = stream_write.shutdown().await;
    });
    tokio::spawn(async move {
        loop {
            match read_process_message(&mut stream_read).await {
                Ok(Some(message)) => {
                    if output.send(message).await.is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                // Reset, when the program has left some of its input unread.
                Err(err) => {
                    debug!("process stream ended: {err:#}");
                    break;
                }
            }
        }
    });
    (inputs, outputs)
}

/// scp and sftp take a session without an exit status for a failed one.
async fn bridge_sftp_channel(channel: Channel<Msg>, stream: ServiceStream) -> Result<()> {
    let (mut chan_read, chan_write) = channel.split();
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);
    let result = {
        let mut from_client = chan_read.make_reader();
        let mut to_client = chan_write.make_writer();
        let input = async {
            let copied = tokio::io::copy(&mut from_client, &mut stream_write).await;
            // The SFTP server ends at the end of its input.
            let _ = stream_write.shutdown().await;
            copied
        };
        let output = tokio::io::copy(&mut stream_read, &mut to_client);
        tokio::pin!(input, output);
        tokio::select! {
            result = &mut output => result,
            _ = &mut input => output.await,
        }
    };
    let _ = chan_write.exit_status(u32::from(result.is_err())).await;
    let _ = chan_write.eof().await;
    let _ = chan_write.close().await;
    result.map(|_| ()).map_err(Into::into)
}

async fn bridge_process_channel(channel: Channel<Msg>, stream: ServiceStream) -> Result<()> {
    let (mut chan_read, chan_write) = channel.split();
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);
    let input_task =
        tokio::spawn(async move { handle_process_input(&mut chan_read, &mut stream_write).await });
    let mut exit_status = None;

    loop {
        // The executor's socket is reset when the program exits with input
        // left unread. The client must still get its exit status and close.
        let message = match read_process_message(&mut stream_read).await {
            Ok(Some(message)) => message,
            Ok(None) => break,
            Err(err) => {
                debug!("process stream ended: {err:#}");
                break;
            }
        };
        match message {
            ProcessOutput::Stdout(data) => {
                if chan_write.data_bytes(data).await.is_err() {
                    break;
                }
            }
            ProcessOutput::Stderr(data) => {
                if chan_write.extended_data_bytes(1, data).await.is_err() {
                    break;
                }
            }
            ProcessOutput::ExitStatus(code) => {
                exit_status = Some(code);
            }
        }
    }

    input_task.abort();
    let _ = input_task.await;
    if let Some(code) = exit_status {
        let _ = chan_write.exit_status(code).await;
    }
    let _ = chan_write.eof().await;
    let _ = chan_write.close().await;
    Ok(())
}

async fn handle_process_input(
    chan_read: &mut russh::ChannelReadHalf,
    stream_write: &mut tokio::io::WriteHalf<ServiceStream>,
) -> Result<()> {
    while let Some(message) = chan_read.wait().await {
        if matches!(message, ChannelMsg::Close) {
            let _ = send_process_message(stream_write, &ProcessInput::Close).await;
            break;
        }
        if let Some(input) = to_process_input(message) {
            send_process_message(stream_write, &input).await?;
        }
    }

    let _ = stream_write.shutdown().await;
    Ok(())
}

/// What the program gets of a client's message, except for the end of the channel.
pub(crate) fn to_process_input(message: ChannelMsg) -> Option<ProcessInput> {
    match message {
        ChannelMsg::Data { data } => Some(ProcessInput::Data(data.to_vec())),
        ChannelMsg::Signal { signal } => executor::map_signal(&signal).map(ProcessInput::Signal),
        ChannelMsg::WindowChange {
            col_width,
            row_height,
            pix_width,
            pix_height,
        } => Some(ProcessInput::Resize(SerializablePtySize {
            rows: clamp_dimension(row_height),
            cols: clamp_dimension(col_width),
            pixel_width: clamp_dimension(pix_width),
            pixel_height: clamp_dimension(pix_height),
        })),
        ChannelMsg::Eof => Some(ProcessInput::Eof),
        _ => None,
    }
}

async fn send_process_message<W>(writer: &mut W, message: &ProcessInput) -> Result<()>
where
    W: AsyncWrite + Unpin,
{
    let payload = serde_json::to_vec(message).context("failed to encode process input")?;
    let length = u32::try_from(payload.len()).context("process input frame too large")?;
    writer.write_u32(length).await?;
    writer.write_all(&payload).await?;
    Ok(())
}

async fn read_process_message<R>(reader: &mut R) -> Result<Option<ProcessOutput>>
where
    R: AsyncRead + Unpin,
{
    let length = match reader.read_u32().await {
        Ok(length) => length as usize,
        Err(err) if err.kind() == ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err).context("failed to read process output frame length"),
    };

    if length > 1024 * 1024 {
        anyhow::bail!("process output frame length {length} exceeds the supported limit");
    }

    let mut buffer = vec![0_u8; length];
    reader
        .read_exact(&mut buffer)
        .await
        .context("failed to read process output frame body")?;
    let message =
        serde_json::from_slice(&buffer).context("failed to decode process output frame")?;
    Ok(Some(message))
}

async fn proxy_stream<A, B>(mut channel: A, mut stream: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut channel, &mut stream)
        .await
        .map(|_| ())
        .map_err(Into::into)
}

/// The usable ones of the host keys, or a new one at the first path.
fn load_host_keys(paths: &[PathBuf], required_rsa_size: u32) -> Result<Vec<PrivateKey>> {
    let first = paths.first().context("no HostKey is configured")?;
    let mut keys: Vec<PrivateKey> = Vec::new();
    let mut first_error = None;
    for path in paths.iter().filter(|path| path.exists()) {
        match load_or_generate_host_key(path) {
            Ok(key) if is_short_rsa_key(key.public_key().key_data(), required_rsa_size) => {
                let err = anyhow!("it is shorter than RequiredRSASize");
                warn!("host key {} is not used: {err}", path.display());
                first_error.get_or_insert(err);
            }
            // One key for each algorithm can be offered.
            Ok(key) if keys.iter().any(|own| own.algorithm() == key.algorithm()) => {
                warn!(
                    "host key {} is not used: a second one of its kind",
                    path.display()
                );
            }
            Ok(key) => keys.push(key),
            Err(err) => {
                warn!("host key {} is not used: {err:#}", path.display());
                first_error.get_or_insert(err);
            }
        }
    }
    if keys.is_empty() {
        // Never in place of a key that is there and cannot be used.
        if let Some(err) = first_error {
            return Err(err);
        }
        keys.push(load_or_generate_host_key(first)?);
    }
    Ok(keys)
}

/// The certificates that belong to a host key. Without one the daemon still has the
/// bare key, so a bad one is a warning only.
fn load_host_certificates(paths: &[PathBuf], keys: &[PrivateKey]) -> Vec<ssh_key::Certificate> {
    let load = |path: &PathBuf| -> Result<ssh_key::Certificate> {
        let certificate = ssh_key::Certificate::read_file(path)?;
        if !certificate.cert_type().is_host() {
            anyhow::bail!("it is for users");
        }
        if !keys
            .iter()
            .any(|key| key.public_key().key_data() == certificate.public_key())
        {
            anyhow::bail!("no HostKey belongs to it");
        }
        certificate
            .verify_signature()
            .context("its signature is wrong")?;
        Ok(certificate)
    };
    let mut certificates = Vec::new();
    for path in paths {
        match load(path) {
            Ok(certificate) => certificates.push(certificate),
            Err(err) => warn!("host certificate {} is not used: {err:#}", path.display()),
        }
    }
    certificates
}

/// In OpenSSH's format, or in PEM, as cloud-init's users often give an RSA key.
fn read_host_key(path: &std::path::Path) -> Result<PrivateKey> {
    let text = std::fs::read_to_string(path)?;
    let key = if text.contains("BEGIN OPENSSH PRIVATE KEY") {
        PrivateKey::from_openssh(&text)?
    } else {
        russh::keys::decode_secret_key(&text, None)?
    };
    // The numbers of an RSA key are not checked before it signs.
    if matches!(key.algorithm(), Algorithm::Rsa { .. }) {
        let signature = key
            .sign("host-key", ssh_key::HashAlg::Sha512, b"test")
            .context("it cannot sign")?;
        key.public_key()
            .verify("host-key", b"test", &signature)
            .context("its two halves do not belong together")?;
    }
    Ok(key)
}

fn load_or_generate_host_key(path: &PathBuf) -> Result<PrivateKey> {
    if path.exists() {
        let key = read_host_key(path)
            .with_context(|| format!("failed to read host key {}", path.display()))?;
        verify_private_host_key_file_permissions(path)?;
        return Ok(key);
    }

    if let Some(parent) = path.parent() {
        if parent.exists() {
            verify_host_key_directory(parent)?;
        } else {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed to create {}", parent.display()))?;
            ensure_private_host_key_directory(parent)
                .with_context(|| format!("failed to secure {}", parent.display()))?;
        }
    }

    let mut rng = UnwrapErr(getrandom::SysRng);
    let key =
        PrivateKey::random(&mut rng, Algorithm::Ed25519).context("failed to generate host key")?;
    key.write_openssh_file(path, ssh_key::LineEnding::LF)
        .with_context(|| format!("failed to write host key {}", path.display()))?;
    verify_private_host_key_file_permissions(path)?;
    let public = path.with_added_extension("pub");
    key.public_key()
        .write_openssh_file(&public)
        .with_context(|| format!("failed to write {}", public.display()))?;
    info!("generated new host key at {}", path.display());
    Ok(key)
}

#[cfg(unix)]
fn verify_private_host_key_file_permissions(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to stat host key {}", path.display()))?
        .permissions()
        .mode()
        & 0o777;

    if mode & 0o077 != 0 {
        anyhow::bail!(
            "host key {} has insecure permissions {:03o}; group/other access bits must be unset",
            path.display(),
            mode
        );
    }

    Ok(())
}

#[cfg(not(unix))]
fn verify_private_host_key_file_permissions(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

/// Others may read a directory such as /etc/ssh, so its mode stays. Whoever can
/// write it can replace the key.
#[cfg(unix)]
fn verify_host_key_directory(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    let mode = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {}", path.display()))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o022 != 0 {
        anyhow::bail!(
            "no host key is made in {}, which others can write (mode {mode:03o})",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn verify_host_key_directory(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

#[cfg(unix)]
fn ensure_private_host_key_directory(path: &std::path::Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;

    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("failed to set directory mode 0700 on {}", path.display()))
}

#[cfg(not(unix))]
fn ensure_private_host_key_directory(_path: &std::path::Path) -> Result<()> {
    Ok(())
}

fn build_ssh_config(state: &AppState) -> server::Config {
    server::Config {
        // The default names the library and its version.
        server_id: russh::SshId::Standard(
            format!("SSH-2.0-{}", state.config.server_version).into(),
        ),
        methods: MethodSet::from(&[MethodKind::PublicKey][..]),
        auth_rejection_time: state.config.auth_rejection_time,
        // Every client asks with "none" first to learn the methods. The answer
        // is the same for every name, so a delay protects nothing.
        auth_rejection_time_initial: Some(Duration::ZERO),
        keys: state.host_keys.clone(),
        certificates: state.host_certificates.clone(),
        preferred: public_exposure_preferred(),
        max_auth_attempts: state.config.max_auth_attempts,
        inactivity_timeout: Some(state.config.inactivity_timeout),
        keepalive_interval: Some(state.config.keepalive_interval),
        keepalive_max: state.config.keepalive_max,
        nodelay: state.config.nodelay,
        channel_buffer_size: state.config.channel_buffer_size,
        event_buffer_size: state.config.event_buffer_size,
        window_size: state.config.window_size,
        maximum_packet_size: state.config.maximum_packet_size,
        ..Default::default()
    }
}

fn build_child_env(
    login: &Login,
    requested_env: &BTreeMap<String, String>,
    term: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();

    for (key, value) in requested_env {
        env.insert(key.clone(), value.clone());
    }

    env.entry("HOME".to_string())
        .or_insert_with(|| login.home_dir.to_string_lossy().into_owned());
    env.entry("USER".to_string())
        .or_insert_with(|| login.username.clone());
    env.entry("LOGNAME".to_string())
        .or_insert_with(|| login.username.clone());
    env.entry("SHELL".to_string())
        .or_insert_with(|| login.shell.to_string_lossy().into_owned());

    if let Some(term) = term {
        env.entry("TERM".to_string())
            .or_insert_with(|| term.to_string());
    }

    env
}

fn to_executor_pty_request(pty: &PtyRequest) -> SerializablePtyRequest {
    SerializablePtyRequest {
        term: pty.term.clone(),
        size: SerializablePtySize {
            rows: pty.size.rows,
            cols: pty.size.cols,
            pixel_width: pty.size.pixel_width,
            pixel_height: pty.size.pixel_height,
        },
        modes: pty.modes.clone(),
    }
}

#[cfg(unix)]
fn daemon_username() -> Result<String> {
    let uid = getuid();
    let user = User::from_uid(uid)
        .context("failed to resolve daemon user from current uid")?
        .ok_or_else(|| anyhow!("no passwd entry for daemon uid {}", uid.as_raw()))?;
    Ok(user.name)
}

#[cfg(not(unix))]
fn daemon_username() -> Result<String> {
    std::env::var("USERNAME")
        .or_else(|_| std::env::var("USER"))
        .context("failed to determine current username from environment")
}

fn login_user_matches_daemon(requested_user: &str, daemon_username: &str) -> bool {
    requested_user == daemon_username
}

pub(crate) fn is_user_key_algorithm_allowed(algorithm: &ssh_key::Algorithm) -> bool {
    matches!(
        algorithm,
        ssh_key::Algorithm::Ed25519
            | ssh_key::Algorithm::SkEd25519
            | ssh_key::Algorithm::Ecdsa { .. }
            | ssh_key::Algorithm::SkEcdsaSha2NistP256
            | ssh_key::Algorithm::Rsa { .. }
    )
}

pub(crate) fn is_short_rsa_key(key: &ssh_key::public::KeyData, required: u32) -> bool {
    key.rsa().is_some_and(|key| key.key_size() < required)
}

fn user_signature_algorithms() -> Vec<ssh_key::Algorithm> {
    let ecdsa = |curve| ssh_key::Algorithm::Ecdsa { curve };
    let rsa = |hash| ssh_key::Algorithm::Rsa { hash: Some(hash) };
    vec![
        ssh_key::Algorithm::Ed25519,
        ssh_key::Algorithm::SkEd25519,
        ecdsa(ssh_key::EcdsaCurve::NistP256),
        ecdsa(ssh_key::EcdsaCurve::NistP384),
        ecdsa(ssh_key::EcdsaCurve::NistP521),
        ssh_key::Algorithm::SkEcdsaSha2NistP256,
        rsa(ssh_key::HashAlg::Sha512),
        rsa(ssh_key::HashAlg::Sha256),
    ]
}

fn public_exposure_preferred() -> russh::Preferred {
    russh::Preferred {
        kex: Cow::Owned(vec![
            russh::kex::MLKEM768X25519_SHA256,
            russh::kex::CURVE25519,
            russh::kex::CURVE25519_PRE_RFC_8731,
            russh::kex::EXTENSION_SUPPORT_AS_SERVER,
            russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
        ]),
        // Sent to clients as server-sig-algs, so it lists every user key
        // algorithm accepted below. A client signs with an RSA key only when
        // this names a SHA-2 variant. An RSA host key signs with these too.
        key: Cow::Owned(user_signature_algorithms()),
        // For clients only. The server offers the certificates that it has.
        host_key_certificates: Cow::Borrowed(&[]),
        cipher: Cow::Owned(vec![
            russh::cipher::CHACHA20_POLY1305,
            russh::cipher::AES_256_GCM,
            russh::cipher::AES_256_CTR,
            russh::cipher::AES_128_CTR,
        ]),
        mac: Cow::Owned(vec![
            russh::mac::HMAC_SHA512_ETM,
            russh::mac::HMAC_SHA256_ETM,
            russh::mac::HMAC_SHA512,
            russh::mac::HMAC_SHA256,
        ]),
        compression: Cow::Owned(vec![russh::compression::NONE]),
    }
}

/// OpenSSH's variables that name both ends of the connection.
fn connection_env(peer: Option<SocketAddr>, local: Option<SocketAddr>) -> BTreeMap<String, String> {
    let (Some(peer), Some(local)) = (peer, local) else {
        return BTreeMap::new();
    };
    let ip = |address: SocketAddr| address.ip().to_canonical();
    let (from, to) = (ip(peer), ip(local));
    let (from_port, to_port) = (peer.port(), local.port());
    BTreeMap::from([
        (
            "SSH_CLIENT".to_string(),
            format!("{from} {from_port} {to_port}"),
        ),
        (
            "SSH_CONNECTION".to_string(),
            format!("{from} {from_port} {to} {to_port}"),
        ),
    ])
}

fn peer_label(peer: Option<std::net::SocketAddr>) -> String {
    peer.map(|peer| peer.to_string())
        .unwrap_or_else(|| "<unknown peer>".to_string())
}

fn panic_payload_message(payload: &(dyn std::any::Any + Send)) -> String {
    if let Some(message) = payload.downcast_ref::<&'static str>() {
        (*message).to_string()
    } else if let Some(message) = payload.downcast_ref::<String>() {
        message.clone()
    } else {
        "<non-string panic payload>".to_string()
    }
}

fn is_login_grace_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                io_err.kind() == ErrorKind::TimedOut
                    && io_err
                        .to_string()
                        .contains("login grace time exceeded before authentication completed")
            })
    })
}

fn is_kex_start_timeout(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<std::io::Error>()
            .is_some_and(|io_err| {
                io_err.kind() == ErrorKind::TimedOut
                    && io_err.to_string().contains(
                        "key exchange did not start before the configured timeout elapsed",
                    )
            })
    })
}

fn preauth_timeout_details(
    config: &AppConfig,
    err: &anyhow::Error,
) -> Option<(&'static str, u128)> {
    if is_login_grace_timeout(err) {
        Some(("login-grace-timeout", config.login_grace_time.as_millis()))
    } else if is_kex_start_timeout(err) {
        Some(("kex-start-timeout", config.kex_start_timeout.as_millis()))
    } else {
        None
    }
}

fn is_malformed_connection_error(err: &anyhow::Error) -> bool {
    err.chain().any(|cause| {
        cause
            .downcast_ref::<russh::Error>()
            .is_some_and(|russh_err| {
                matches!(
                    russh_err,
                    russh::Error::Version
                        | russh::Error::PacketAuth
                        | russh::Error::PacketSize(_)
                        | russh::Error::DecryptionError
                        | russh::Error::StrictKeyExchangeViolation { .. }
                        | russh::Error::SshEncoding(_)
                        | russh::Error::Inconsistent
                        | russh::Error::KexInit
                )
            })
    })
}

fn clamp_dimension(value: u32) -> u16 {
    let value = value.max(1);
    value.min(u16::MAX as u32) as u16
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;
    #[cfg(unix)]
    use tempfile::TempDir;

    #[test]
    fn names_both_ends_of_the_connection() {
        let ends = ["[::ffff:192.0.2.1]:50000", "192.0.2.2:22"].map(|end| end.parse().ok());
        let env = connection_env(ends[0], ends[1]);
        assert_eq!(env["SSH_CLIENT"], "192.0.2.1 50000 22");
        assert_eq!(env["SSH_CONNECTION"], "192.0.2.1 50000 192.0.2.2 22");
        assert!(connection_env(ends[0], None).is_empty());
    }

    #[test]
    fn rejects_non_matching_login_usernames() {
        assert!(login_user_matches_daemon("uli", "uli"));
        assert!(!login_user_matches_daemon("root", "uli"));
    }

    #[test]
    fn auth_rejection_logs_do_not_include_login_names() {
        let message = auth_rejection_log_message(
            Some(SocketAddr::from(([192, 0, 2, 1], 2222))),
            "auth-reject-username",
            "requested login user is not permitted",
        );

        assert_eq!(
            message,
            "event=auth_rejected peer=192.0.2.1:2222 category=auth-reject-username reason=\"requested login user is not permitted\""
        );
        assert!(!message.contains("user="));
        assert!(!message.contains("uli"));
        assert!(!message.contains("alice"));
    }

    #[test]
    fn allows_only_modern_user_key_algorithms() {
        assert!(is_user_key_algorithm_allowed(&ssh_key::Algorithm::Ed25519));
        assert!(is_user_key_algorithm_allowed(
            &ssh_key::Algorithm::SkEd25519
        ));
        assert!(is_user_key_algorithm_allowed(&ssh_key::Algorithm::Ecdsa {
            curve: ssh_key::EcdsaCurve::NistP256,
        }));
        assert!(is_user_key_algorithm_allowed(
            &ssh_key::Algorithm::SkEcdsaSha2NistP256
        ));
        assert!(!is_user_key_algorithm_allowed(&ssh_key::Algorithm::Dsa));
        assert!(is_user_key_algorithm_allowed(&ssh_key::Algorithm::Rsa {
            hash: None
        }));
    }

    #[test]
    fn public_exposure_preference_disables_host_key_certificates() {
        assert!(public_exposure_preferred().host_key_certificates.is_empty());
    }

    #[test]
    fn rsa_signatures_are_made_with_sha_2_only() {
        let offered = public_exposure_preferred().key;
        assert!(offered.iter().all(is_user_key_algorithm_allowed));
        assert!(!offered.contains(&Algorithm::Rsa { hash: None }));
    }

    #[cfg(unix)]
    #[test]
    fn uses_rsa_host_keys_in_both_formats() {
        use russh::keys::ssh_key::private::RsaKeypair;
        let tempdir = TempDir::new().unwrap();
        let path = tempdir.path().join("rsa");
        let make = || RsaKeypair::random(&mut UnwrapErr(getrandom::SysRng), 2048).unwrap();
        let pair = make();
        let key = PrivateKey::from(pair.clone());
        let write = |text: &str| {
            std::fs::write(&path, text).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        };
        let load = |required| load_host_keys(std::slice::from_ref(&path), required);
        let mut pem = Vec::new();
        russh::keys::encode_pkcs8_pem(&key, &mut pem).unwrap();
        let own = key.to_openssh(ssh_key::LineEnding::LF).unwrap();
        for text in [own.as_str(), std::str::from_utf8(&pem).unwrap()] {
            write(text);
            let found = load(1024).unwrap();
            assert_eq!(found.len(), 1);
            assert_eq!(
                found[0].public_key().key_data(),
                key.public_key().key_data()
            );
            // Too short, it is not used, and nothing is put in its place.
            assert!(load(3072).is_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
        // The private half of another key.
        let mixed = RsaKeypair::new(make().public().clone(), pair.private().clone()).unwrap();
        let mixed = PrivateKey::from(mixed);
        write(&mixed.to_openssh(ssh_key::LineEnding::LF).unwrap());
        assert!(load(1024).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn makes_host_keys_only_in_directories_of_their_own() {
        let tempdir = TempDir::new().unwrap();
        let mode =
            |path: &std::path::Path| std::fs::metadata(path).unwrap().permissions().mode() & 0o777;

        let made = tempdir.path().join("made");
        load_or_generate_host_key(&made.join("ssh_host_ed25519_key")).unwrap();
        assert_eq!(mode(&made), 0o700);

        for (name, existing, usable) in [("read", 0o755, true), ("written", 0o777, false)] {
            let directory = tempdir.path().join(name);
            std::fs::create_dir(&directory).unwrap();
            std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(existing))
                .unwrap();
            let key = directory.join("ssh_host_ed25519_key");
            assert_eq!(load_or_generate_host_key(&key).is_ok(), usable, "{name}");
            assert_eq!(key.exists(), usable, "{name}");
            assert_eq!(mode(&directory), existing, "{name}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn loads_every_usable_host_key_and_never_replaces_one() {
        let tempdir = TempDir::new().unwrap();
        let path = |name: &str| tempdir.path().join(name);
        let write = |name: &str, algorithm: Algorithm| {
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), algorithm)
                .unwrap()
                .write_openssh_file(&path(name), ssh_key::LineEnding::LF)
                .unwrap();
        };
        let curve = ssh_key::EcdsaCurve::NistP256;
        let paths = [path("ed25519"), path("ecdsa")];

        write("ecdsa", Algorithm::Ecdsa { curve });
        let keys = load_host_keys(&paths, 1024).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].algorithm(), Algorithm::Ecdsa { curve });
        assert!(!path("ed25519").exists());

        write("ed25519", Algorithm::Ed25519);
        assert_eq!(load_host_keys(&paths, 1024).unwrap().len(), 2);

        std::fs::set_permissions(path("ed25519"), std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(load_host_keys(&paths, 1024).unwrap().len(), 1);
        std::fs::remove_file(path("ecdsa")).unwrap();
        let before = std::fs::read(path("ed25519")).unwrap();
        assert!(load_host_keys(&paths, 1024).is_err());
        assert_eq!(std::fs::read(path("ed25519")).unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn uses_only_certificates_of_its_host_keys() {
        use ssh_key::certificate::{Builder, CertType};
        let new =
            || PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let (authority, own, other) = (new(), new(), new());
        let root = tempfile::TempDir::new().unwrap();
        let mut paths = vec![root.path().join("missing")];
        for (name, key, kind) in [
            ("good", &own, CertType::Host),
            ("other", &other, CertType::Host),
            ("user", &own, CertType::User),
        ] {
            let data = key.public_key().key_data().clone();
            let mut builder = Builder::new(vec![1; 16], data, 0, u64::MAX).unwrap();
            builder.cert_type(kind).unwrap();
            builder.key_id(name).unwrap();
            builder.valid_principal("h").unwrap();
            let path = root.path().join(name);
            builder.sign(&authority).unwrap().write_file(&path).unwrap();
            paths.push(path);
        }
        let found = load_host_certificates(&paths, &[own]);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].key_id(), "good");
    }

    #[test]
    fn rejects_host_keys_with_group_or_other_permissions() {
        let tempdir = TempDir::new().unwrap();
        let host_key_path = tempdir.path().join("ssh_host_ed25519_key");

        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519)
            .unwrap()
            .write_openssh_file(&host_key_path, ssh_key::LineEnding::LF)
            .unwrap();
        std::fs::set_permissions(&host_key_path, std::fs::Permissions::from_mode(0o644)).unwrap();

        let err = load_or_generate_host_key(&host_key_path).unwrap_err();
        assert!(err.to_string().contains("insecure permissions"));
    }

    #[test]
    fn builds_public_exposure_ssh_config_from_app_config() {
        let mut config = AppConfig::defaults().unwrap();
        config.max_auth_attempts = 7;
        config.auth_rejection_time = std::time::Duration::from_secs(4);
        config.keepalive_interval = std::time::Duration::from_secs(42);
        config.keepalive_max = 5;
        config.channel_buffer_size = 24;
        config.event_buffer_size = 12;
        config.window_size = 123_456;
        config.maximum_packet_size = 16_384;
        config.nodelay = false;

        let host_key =
            PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap();
        let authorized_keys_max_size = config.authorized_keys_max_size;
        let authorized_keys_max_entries = config.authorized_keys_max_entries;
        let authorized_keys_reload_interval = config.authorized_keys_reload_interval;
        let state = AppState {
            admission: AdmissionController::new(AdmissionConfig::from_app_config(&config)),
            config,
            host_keys: vec![host_key],
            host_certificates: Vec::new(),
            executor: ExecutorClient::inert_for_tests().unwrap(),
            own_login: None,
            authorized_keys: AuthorizedKeysStore::empty_missing(
                PathBuf::from("/tmp/authorized_keys"),
                authorized_keys_max_size,
                authorized_keys_max_entries,
                authorized_keys_reload_interval,
            ),
            log_limiter: LogLimiter::new(Duration::from_secs(30), 64),
            sessions: Sessions::default(),
            metrics: ServerMetrics::new(64),
        };

        let ssh_config = build_ssh_config(&state);

        assert_eq!(
            ssh_config.methods,
            MethodSet::from(&[MethodKind::PublicKey][..])
        );
        assert_eq!(
            ssh_config.auth_rejection_time,
            std::time::Duration::from_secs(4)
        );
        assert_eq!(
            ssh_config.auth_rejection_time_initial,
            Some(std::time::Duration::ZERO)
        );
        assert_eq!(ssh_config.max_auth_attempts, 7);
        assert_eq!(
            ssh_config.keepalive_interval,
            Some(std::time::Duration::from_secs(42))
        );
        assert_eq!(ssh_config.keepalive_max, 5);
        assert_eq!(ssh_config.channel_buffer_size, 24);
        assert_eq!(ssh_config.event_buffer_size, 12);
        assert_eq!(ssh_config.window_size, 123_456);
        assert_eq!(ssh_config.maximum_packet_size, 16_384);
        assert!(!ssh_config.nodelay);
        assert_eq!(
            ssh_config.preferred.kex.as_ref(),
            &[
                russh::kex::MLKEM768X25519_SHA256,
                russh::kex::CURVE25519,
                russh::kex::CURVE25519_PRE_RFC_8731,
                russh::kex::EXTENSION_SUPPORT_AS_SERVER,
                russh::kex::EXTENSION_OPENSSH_STRICT_KEX_AS_SERVER,
            ]
        );
        assert_eq!(
            ssh_config
                .preferred
                .key
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>(),
            [
                "ssh-ed25519",
                "sk-ssh-ed25519@openssh.com",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
                "sk-ecdsa-sha2-nistp256@openssh.com",
                "rsa-sha2-512",
                "rsa-sha2-256",
            ]
        );
        assert_eq!(
            ssh_config.preferred.cipher.as_ref(),
            &[
                russh::cipher::CHACHA20_POLY1305,
                russh::cipher::AES_256_GCM,
                russh::cipher::AES_256_CTR,
                russh::cipher::AES_128_CTR,
            ]
        );
        assert_eq!(
            ssh_config.preferred.mac.as_ref(),
            &[
                russh::mac::HMAC_SHA512_ETM,
                russh::mac::HMAC_SHA256_ETM,
                russh::mac::HMAC_SHA512,
                russh::mac::HMAC_SHA256,
            ]
        );
        assert_eq!(
            ssh_config.preferred.compression.as_ref(),
            &[russh::compression::NONE]
        );
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn takes_only_a_listening_tcp_socket() {
        let own = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = own.local_addr().unwrap();
        let client = std::net::TcpStream::connect(address).unwrap();
        assert!(listener_from(client.into()).is_err());
        assert!(listener_from(std::fs::File::open("/dev/null").unwrap().into()).is_err());
        let directory = TempDir::new().unwrap();
        let other = std::os::unix::net::UnixListener::bind(directory.path().join("s")).unwrap();
        assert!(listener_from(other.into()).is_err());
        // The connection from above still waits there.
        let listener = listener_from(own.into()).unwrap();
        assert_eq!(listener.local_addr().unwrap(), address);
        assert!(listener.accept().await.is_ok());
    }

    #[tokio::test]
    async fn supervised_connection_tasks_isolate_panics() {
        let peer: SocketAddr = "127.0.0.1:2222".parse().unwrap();
        let handle = spawn_supervised_connection(peer, async move {
            panic!("boom");
            #[allow(unreachable_code)]
            Ok(())
        });

        assert!(handle.await.is_ok());
    }
}
