use std::collections::{BTreeMap, HashMap};
use std::ffi::OsString;
use std::io::{Read, Write};
#[cfg(unix)]
use std::mem::MaybeUninit;
use std::net::IpAddr;
use std::path::PathBuf;
use std::process::Stdio;
#[cfg(unix)]
use std::process::{Child, Command as StdCommand};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc as std_mpsc};
use std::thread;

#[cfg(unix)]
use std::io::{IoSlice, IoSliceMut};
#[cfg(unix)]
use std::os::fd::{AsRawFd, OwnedFd};
#[cfg(unix)]
use std::os::unix::net::UnixStream as StdUnixStream;

use anyhow::{Context, Result, anyhow};
use log::debug;
#[cfg(unix)]
use log::warn;

#[cfg(target_os = "linux")]
use nix::fcntl::OFlag;
#[cfg(unix)]
use nix::fcntl::{FcntlArg, FdFlag, fcntl};
#[cfg(unix)]
use nix::sys::signal::{Signal, kill, killpg};
#[cfg(unix)]
use nix::sys::socket::{
    AddressFamily, ControlMessage, MsgFlags, SockFlag, SockType, sendmsg, socketpair,
};
#[cfg(unix)]
use nix::unistd::{Pid, dup};
#[cfg(unix)]
use rustix::net::{RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, ReturnFlags, recvmsg};

use portable_pty::{
    Child as PtyChild, ChildKiller, CommandBuilder, MasterPty, PtySize, native_pty_system,
};
use russh::Sig;
use russh::server;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::UnixStream;
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{ChildStdin, Command};
use tokio::sync::{mpsc, oneshot};

#[cfg(unix)]
pub use crate::accounts::{AccountPolicy, DEFAULT_KEYS_FILES, LoginProof, become_user};
#[cfg(unix)]
use crate::accounts::{Approved, UsedSessions};
use crate::config::ExecMode;
use crate::rules::Limits;
use crate::sftp::LocalSftp;

/// On Unix the executor runs in a separate process and communicates via a Unix
/// domain socket pair.  On other platforms it runs in-process and the "service
/// stream" is an in-memory duplex channel.
#[cfg(unix)]
pub type ServiceStream = tokio::net::UnixStream;

#[cfg(not(unix))]
pub type ServiceStream = tokio::io::DuplexStream;

#[cfg(unix)]
const MAX_CONTROL_MESSAGE_SIZE: usize = 64 * 1024;
const MAX_SESSION_MESSAGE_SIZE: usize = 1024 * 1024;

/// Output chunks (of up to 8 KiB) held for a slow client. When they are used up
/// the process blocks on its own output, as it would on a slow terminal.
const OUTPUT_QUEUE_CHUNKS: usize = 16;
/// Input waiting for a terminal whose program does not read. When it is full
/// the relay stops reading, and the SSH window then stops the client.
const INPUT_QUEUE_CHUNKS: usize = 16;

fn encode_message<T: Serialize>(message: &T, context: &'static str) -> Result<Vec<u8>> {
    serde_json::to_vec(message).context(context)
}

fn decode_message<T>(payload: &[u8], context: &'static str) -> Result<T>
where
    T: for<'de> Deserialize<'de>,
{
    serde_json::from_slice(payload).context(context)
}

#[derive(Clone)]
pub struct ExecutorClient {
    inner: Arc<ExecutorClientInner>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ProcessRequest {
    pub pty: Option<SerializablePtyRequest>,
    pub env: BTreeMap<String, String>,
    pub command: Option<String>,
    /// The token of the socket that leads to the client's agent.
    pub agent: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct SerializablePtyRequest {
    pub term: String,
    pub size: SerializablePtySize,
    /// RFC 4254 section 8 opcodes with their arguments.
    #[serde(default)]
    pub modes: Vec<(u8, u32)>,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub struct SerializablePtySize {
    pub rows: u16,
    pub cols: u16,
    pub pixel_width: u16,
    pub pixel_height: u16,
}

#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
pub enum ExecutorSignal {
    Abrt,
    Alrm,
    Fpe,
    Hup,
    Ill,
    Int,
    Kill,
    Pipe,
    Quit,
    Segv,
    Term,
    Usr1,
}

#[derive(Debug, Deserialize, Serialize)]
pub enum ProcessInput {
    Data(Vec<u8>),
    Signal(ExecutorSignal),
    Resize(SerializablePtySize),
    Eof,
    Close,
}

#[derive(Debug, Deserialize, Serialize)]
pub enum ProcessOutput {
    Stdout(Vec<u8>),
    Stderr(Vec<u8>),
    ExitStatus(u32),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ExecutorHello {
    home_dir: PathBuf,
    shell: PathBuf,
    exec_mode: ExecMode,
    /// Start an interactive shell as a login shell.
    login_shell: bool,
    limits: Limits,
    /// Always set for the login's processes, whatever a request says.
    #[serde(default)]
    env: BTreeMap<String, String>,
}

impl ExecutorHello {
    /// Refuse a process that this login may not start, and keep its limits.
    fn admit(&self, request: &mut ProcessRequest) -> Result<()> {
        // The process that asks reads the network. With another variable, such as
        // one of the dynamic linker, a forced command would be no limit.
        if self.limits.command.is_some() {
            request
                .env
                .retain(|name, _| is_env_allowed(name) || is_env_of_connection(name));
        }
        request.env.extend(self.env.clone());
        self.limits.apply(
            request.pty.is_some(),
            &mut request.command,
            &mut request.env,
        )
    }

    /// `-l` is an error for some other programs that are used as a shell.
    fn starts_login_shell(&self) -> bool {
        self.login_shell
            && matches!(
                self.shell.file_name().and_then(|name| name.to_str()),
                Some("ash" | "bash" | "brush" | "dash" | "fish" | "ksh" | "sh" | "zsh")
            )
    }
}

/// What a client may set.
pub(crate) fn is_env_allowed(name: &str) -> bool {
    matches!(name, "TERM" | "COLORTERM" | "LANG" | "TZ") || name.starts_with("LC_")
}

fn is_env_of_connection(name: &str) -> bool {
    matches!(name, "SSH_CONNECTION" | "SSH_CLIENT")
}

/// What a remote forward listens on. `localhost` is every loopback address and an
/// empty address, or `*`, every address there is (RFC 4254 section 7.1), so that
/// takes one socket for IPv4 and one for IPv6.
struct ForwardListener {
    first: TcpListener,
    second: Option<TcpListener>,
}

impl ForwardListener {
    async fn bind(address: &str, port: u16) -> std::io::Result<Self> {
        let (first, second) = match address {
            "localhost" => ("127.0.0.1", Some(std::net::Ipv6Addr::LOCALHOST)),
            "" | "*" => ("0.0.0.0", Some(std::net::Ipv6Addr::UNSPECIFIED)),
            address => (address, None),
        };
        let first = TcpListener::bind((first, port)).await?;
        let port = first.local_addr()?.port();
        // The system may have no IPv6.
        let second = second.and_then(|address| {
            bind_ipv6_only(address, port)
                .inspect_err(|err| debug!("no remote forward on [{address}]:{port}: {err}"))
                .ok()
        });
        Ok(Self { first, second })
    }

    fn port(&self) -> std::io::Result<u16> {
        Ok(self.first.local_addr()?.port())
    }

    async fn accept(&self) -> std::io::Result<(TcpStream, std::net::SocketAddr)> {
        match &self.second {
            None => self.first.accept().await,
            Some(second) => tokio::select! {
                accepted = self.first.accept() => accepted,
                accepted = second.accept() => accepted,
            },
        }
    }
}

/// Without this option the socket for `::` takes the IPv4 addresses as well.
fn bind_ipv6_only(address: std::net::Ipv6Addr, port: u16) -> std::io::Result<TcpListener> {
    let socket = tokio::net::TcpSocket::new_v6()?;
    #[cfg(unix)]
    rustix::net::sockopt::set_ipv6_v6only(&socket, true)?;
    socket.set_reuseaddr(true)?;
    socket.bind((address, port).into())?;
    socket.listen(128)
}

pub struct StartedRemoteForward {
    pub token: u64,
    pub bound_port: u32,
}

// ─── Unix-only IPC machinery ─────────────────────────────────────────────────

#[cfg(unix)]
#[derive(Clone, Debug, Deserialize, Serialize)]
enum ExecutorRequest {
    Hello(ExecutorHello),
    /// Makes this executor the one that decides about logins. It then runs
    /// nothing itself, but starts one executor for each login, as its user.
    Accounts(AccountPolicy),
    CheckKey {
        request_id: u64,
        user: String,
        peer: IpAddr,
        key: Vec<u8>,
    },
    OpenLogin {
        request_id: u64,
        user: String,
        peer: IpAddr,
        proof: LoginProof,
    },
    StartProcess {
        request_id: u64,
        request: ProcessRequest,
    },
    StartSftp {
        request_id: u64,
    },
    ConnectTcp {
        request_id: u64,
        host: String,
        port: u16,
    },
    StartRemoteForward {
        request_id: u64,
        token: u64,
        bind_address: String,
        bind_port: u16,
    },
    CancelRemoteForward {
        request_id: u64,
        token: u64,
    },
    /// Make a socket for the client's agent. Its connections come back like those
    /// of a remote forward.
    StartAgent {
        request_id: u64,
        token: u64,
    },
    CancelAgent {
        request_id: u64,
        token: u64,
    },
}

#[cfg(unix)]
#[derive(Debug, Deserialize, Serialize)]
enum ExecutorResponse {
    HelloAck,
    RequestOk {
        request_id: u64,
        detail: ResponseDetail,
    },
    RequestErr {
        request_id: u64,
        message: String,
    },
    RemoteForwardIncoming {
        token: u64,
        originator_address: String,
        originator_port: u32,
    },
}

#[cfg(unix)]
#[derive(Clone, Debug, Deserialize, Serialize)]
enum ResponseDetail {
    Empty,
    BoundPort(u16),
    /// The control socket of the login's executor is attached.
    Login {
        home_dir: PathBuf,
        shell: PathBuf,
        limits: Limits,
    },
}

/// An authenticated user's own executor.
#[cfg(unix)]
pub struct OpenedLogin {
    pub executor: ExecutorClient,
    pub home_dir: PathBuf,
    pub shell: PathBuf,
    pub limits: Limits,
}

#[cfg(unix)]
struct ControlReader {
    fd: OwnedFd,
}

#[cfg(unix)]
struct ControlWriter {
    fd: OwnedFd,
}

#[cfg(unix)]
struct TransportPacket<T> {
    message: T,
    attached_fd: Option<OwnedFd>,
}

#[cfg(unix)]
struct RemoteForwardEvent {
    token: u64,
    originator_address: String,
    originator_port: u32,
    stream_fd: OwnedFd,
}

#[cfg(unix)]
struct ExecutorState {
    writer: Arc<Mutex<ControlWriter>>,
    hello: Option<ExecutorHello>,
    accounts: Option<Arc<AccountPolicy>>,
    used_sessions: Arc<Mutex<UsedSessions>>,
    remote_forwards: HashMap<u64, tokio::task::JoinHandle<()>>,
    agents: HashMap<u64, AgentSocket>,
}

/// A socket in a directory of the user's own, for `SSH_AUTH_SOCK`.
#[cfg(unix)]
struct AgentSocket {
    path: PathBuf,
    task: tokio::task::JoinHandle<()>,
}

#[cfg(unix)]
impl AgentSocket {
    fn start(token: u64, writer: Arc<Mutex<ControlWriter>>) -> Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut name = [0; 8];
        getrandom::fill(&mut name).context("no random numbers")?;
        let directory = PathBuf::from(format!("/tmp/ssh-{:016x}", u64::from_ne_bytes(name)));
        // Fails if there is anything of that name.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .with_context(|| directory.display().to_string())?;
        let path = directory.join("agent");
        let listener = match tokio::net::UnixListener::bind(&path) {
            Ok(listener) => listener,
            Err(err) => {
                let _ = std::fs::remove_dir(&directory);
                return Err(err).with_context(|| path.display().to_string());
            }
        };
        let task = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let Ok(stream) = stream.into_std() else {
                    continue;
                };
                let event = ExecutorResponse::RemoteForwardIncoming {
                    token,
                    originator_address: String::new(),
                    originator_port: 0,
                };
                let sent = writer.lock().unwrap().send(&event, Some(stream.into()));
                if let Err(err) = sent {
                    debug!("cannot pass on a connection to the agent: {err:#}");
                    break;
                }
            }
        });
        Ok(Self { path, task })
    }
}

#[cfg(unix)]
impl Drop for AgentSocket {
    fn drop(&mut self) {
        self.task.abort();
        let _ = std::fs::remove_file(&self.path);
        if let Some(directory) = self.path.parent() {
            let _ = std::fs::remove_dir(directory);
        }
    }
}

// ─── Unix executor entry point (child process) ───────────────────────────────

#[cfg(unix)]
pub async fn run_from_control_stdin() -> Result<()> {
    let (read_fd, write_fd) = {
        let stdin = std::io::stdin();
        let read_fd =
            dup(&stdin).context("failed to duplicate executor control stdin for reads")?;
        let write_fd =
            dup(&stdin).context("failed to duplicate executor control stdin for writes")?;
        (read_fd, write_fd)
    };
    set_cloexec(&read_fd)?;
    set_cloexec(&write_fd)?;

    let (request_tx, mut request_rx) =
        mpsc::unbounded_channel::<(ExecutorRequest, Option<OwnedFd>)>();

    thread::spawn(move || {
        let mut reader = ControlReader { fd: read_fd };
        loop {
            let packet = match reader.recv::<ExecutorRequest>() {
                Ok(packet) => packet,
                Err(err) => {
                    debug!("executor control reader stopped: {err:#}");
                    break;
                }
            };

            if request_tx
                .send((packet.message, packet.attached_fd))
                .is_err()
            {
                break;
            }
        }
    });

    let writer = Arc::new(Mutex::new(ControlWriter { fd: write_fd }));
    let mut state = ExecutorState {
        writer,
        hello: None,
        accounts: None,
        used_sessions: Arc::default(),
        remote_forwards: HashMap::new(),
        agents: HashMap::new(),
    };

    while let Some((request, attached_fd)) = request_rx.recv().await {
        match request {
            ExecutorRequest::Accounts(accounts) => state.manage_accounts(accounts)?,
            ExecutorRequest::CheckKey {
                request_id,
                user,
                peer,
                key,
            } => {
                let policy = state.accounts()?;
                let writer = Arc::clone(&state.writer);
                // This can wait for a command, and others must not wait for that.
                tokio::spawn(async move {
                    let result = policy.check_key(&user, peer, &key).await;
                    let result = result.map(|_| ResponseDetail::Empty);
                    if let Err(err) = answer_request(&writer, request_id, result) {
                        debug!("no answer to a key check: {err:#}");
                    }
                });
            }
            ExecutorRequest::OpenLogin {
                request_id,
                user,
                peer,
                proof,
            } => {
                let policy = state.accounts()?;
                let used = Arc::clone(&state.used_sessions);
                let writer = Arc::clone(&state.writer);
                let exec_mode = state
                    .hello
                    .as_ref()
                    .context("executor received a request before startup completed")?
                    .exec_mode;
                tokio::spawn(async move {
                    let opened = match policy.check_login(&user, peer, &proof, &used).await {
                        Ok(approved) => open_login(approved, exec_mode),
                        Err(err) => Err(err),
                    };
                    let answered = match opened {
                        Ok((detail, control)) => writer.lock().unwrap().send(
                            &ExecutorResponse::RequestOk { request_id, detail },
                            Some(control),
                        ),
                        Err(err) => answer_request(&writer, request_id, Err(err)),
                    };
                    if let Err(err) = answered {
                        debug!("no answer to a login: {err:#}");
                    }
                });
            }
            ExecutorRequest::Hello(hello) => {
                if state.hello.is_some() {
                    anyhow::bail!("the settings of an executor cannot be changed");
                }
                state.hello = Some(hello);
                state.send_response(&ExecutorResponse::HelloAck, None)?;
            }
            ExecutorRequest::StartProcess {
                request_id,
                request,
            } => {
                let result = state.start_process(request, attached_fd).await;
                state.send_request_result(request_id, result.map(|_| ResponseDetail::Empty))?;
            }
            ExecutorRequest::StartSftp { request_id } => {
                let result = state.start_sftp(attached_fd).await;
                state.send_request_result(request_id, result.map(|_| ResponseDetail::Empty))?;
            }
            ExecutorRequest::ConnectTcp {
                request_id,
                host,
                port,
            } => {
                let result = state.connect_tcp(host, port, attached_fd).await;
                state.send_request_result(request_id, result.map(|_| ResponseDetail::Empty))?;
            }
            ExecutorRequest::StartRemoteForward {
                request_id,
                token,
                bind_address,
                bind_port,
            } => {
                let result = state
                    .start_remote_forward(token, bind_address, bind_port)
                    .await;
                state.send_request_result(request_id, result.map(ResponseDetail::BoundPort))?;
            }
            ExecutorRequest::CancelRemoteForward { request_id, token } => {
                let result = state.cancel_remote_forward(token);
                state.send_request_result(request_id, result.map(|_| ResponseDetail::Empty))?;
            }
            ExecutorRequest::StartAgent { request_id, token } => {
                let result = state.start_agent(token);
                state.send_request_result(request_id, result.map(|_| ResponseDetail::Empty))?;
            }
            ExecutorRequest::CancelAgent { request_id, token } => {
                state.agents.remove(&token);
                state.send_request_result(request_id, Ok(ResponseDetail::Empty))?;
            }
        }
    }

    Ok(())
}

// ─── Unix ExecutorClient (separate child process via socket pair) ─────────────

#[cfg(unix)]
struct ExecutorClientInner {
    writer: Mutex<ControlWriter>,
    pending: Mutex<HashMap<u64, oneshot::Sender<TransportPacket<ExecutorResponse>>>>,
    remote_forwards: Mutex<HashMap<u64, RemoteForwardRegistration>>,
    next_request_id: AtomicU64,
    next_forward_token: AtomicU64,
    child: Mutex<Option<Child>>,
    /// Ends the task that reads for an adopted executor, and with it the last
    /// copy of the control socket.
    _in_use: Option<oneshot::Sender<()>>,
}

#[cfg(unix)]
#[derive(Clone)]
struct RemoteForwardRegistration {
    session_handle: server::Handle,
    /// The address and the port that the client asked for. None is its agent.
    connected: Option<(String, u32)>,
}

#[cfg(unix)]
impl ExecutorClient {
    pub fn spawn(
        shell: PathBuf,
        exec_mode: ExecMode,
        home_dir: PathBuf,
        limits: Limits,
        program_override: Option<OsString>,
    ) -> Result<Self> {
        let (parent_fd, child_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .context("failed to create executor control socket pair")?;
        set_cloexec(&parent_fd)?;
        set_cloexec(&child_fd)?;

        let mut command = StdCommand::new(executor_program(program_override)?);
        command.arg("--internal-executor");
        command.stdin(Stdio::from(child_fd));
        command.stdout(Stdio::inherit());
        command.stderr(Stdio::inherit());

        let child = command
            .spawn()
            .context("failed to spawn executor process")?;

        let read_fd =
            dup(&parent_fd).context("failed to duplicate executor control fd for parent reads")?;
        let write_fd =
            dup(&parent_fd).context("failed to duplicate executor control fd for parent writes")?;
        drop(parent_fd);
        set_cloexec(&read_fd)?;
        set_cloexec(&write_fd)?;

        let mut reader = ControlReader { fd: read_fd };
        let mut writer = ControlWriter { fd: write_fd };
        writer.send(
            &ExecutorRequest::Hello(ExecutorHello {
                home_dir,
                shell,
                exec_mode,
                login_shell: false,
                limits,
                env: BTreeMap::new(),
            }),
            None,
        )?;

        let hello = reader.recv::<ExecutorResponse>()?;
        if !matches!(hello.message, ExecutorResponse::HelloAck) {
            anyhow::bail!("executor did not acknowledge startup handshake");
        }

        let handle = tokio::runtime::Handle::try_current()
            .context("ExecutorClient::spawn requires a running Tokio runtime")?;
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<RemoteForwardEvent>();
        let inner = Arc::new(ExecutorClientInner {
            writer: Mutex::new(writer),
            pending: Mutex::new(HashMap::new()),
            remote_forwards: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(1),
            next_forward_token: AtomicU64::new(1),
            child: Mutex::new(Some(child)),
            _in_use: None,
        });

        let thread_inner = Arc::clone(&inner);
        let (started_tx, started_rx) = std_mpsc::channel();
        thread::spawn(move || {
            // Signal only after the thread has fully started running user code.
            // This keeps the pre-auth seccomp sandbox from racing a half-started
            // control-reader thread into glibc's thread-registration syscalls.
            let _ = started_tx.send(());
            let mut reader = reader;

            loop {
                let packet = match reader.recv::<ExecutorResponse>() {
                    Ok(packet) => packet,
                    Err(err) => {
                        debug!("executor control channel closed: {err:#}");
                        break;
                    }
                };

                if !thread_inner.accept(packet, &event_tx) {
                    break;
                }
            }

            thread_inner.fail_pending();
        });
        started_rx
            .recv()
            .context("executor control reader thread failed to start")?;

        let dispatch_inner = Arc::clone(&inner);
        handle.spawn(async move {
            while let Some(event) = event_rx.recv().await {
                if let Err(err) = dispatch_remote_forward_event(&dispatch_inner, event).await {
                    warn!("failed to handle executor remote-forward event: {err:#}");
                }
            }
        });

        Ok(Self { inner })
    }

    /// Let this executor decide about logins, and run none itself.
    pub fn manage_accounts(&self, policy: AccountPolicy) -> Result<()> {
        self.inner
            .writer
            .lock()
            .unwrap()
            .send(&ExecutorRequest::Accounts(policy), None)
    }

    /// The reason of a refusal, for the log.
    pub async fn check_key(
        &self,
        user: &str,
        peer: IpAddr,
        key: Vec<u8>,
    ) -> Result<Option<String>> {
        // Both come from a client that has not logged in. No real one is as long.
        if user.len() > 256 || key.len() > 8192 {
            return Ok(Some("user name or key too long".to_string()));
        }
        let request_id = self.inner.next_request_id();
        let request = ExecutorRequest::CheckKey {
            request_id,
            user: user.to_string(),
            peer,
            key,
        };
        match self.inner.request(request, None).await? {
            ExecutorResponse::RequestOk { .. } => Ok(None),
            ExecutorResponse::RequestErr { message, .. } => Ok(Some(message)),
            other => Err(anyhow!(
                "unexpected executor response to key check: {other:?}"
            )),
        }
    }

    pub async fn open_login(
        &self,
        user: &str,
        peer: IpAddr,
        proof: LoginProof,
    ) -> Result<OpenedLogin> {
        let request_id = self.inner.next_request_id();
        let request = ExecutorRequest::OpenLogin {
            request_id,
            user: user.to_string(),
            peer,
            proof,
        };
        let packet = self.inner.request_packet(request, None).await?;
        match (packet.message, packet.attached_fd) {
            (
                ExecutorResponse::RequestOk {
                    detail:
                        ResponseDetail::Login {
                            home_dir,
                            shell,
                            limits,
                        },
                    ..
                },
                Some(control),
            ) => Ok(OpenedLogin {
                executor: Self::adopt(control).await?,
                home_dir,
                shell,
                limits,
            }),
            (ExecutorResponse::RequestErr { message, .. }, _) => {
                Err(anyhow!("no executor for the login: {message}"))
            }
            (other, _) => Err(anyhow!("unexpected executor response to login: {other:?}")),
        }
    }

    /// Use an executor that another process started. The login sandbox allows no
    /// new thread, so a task reads its messages. It holds no reference: the
    /// executor ends when the last client is dropped and its socket closes.
    async fn adopt(control: OwnedFd) -> Result<Self> {
        let read_fd = rustix::io::fcntl_dupfd_cloexec(&control, 0)
            .context("failed to duplicate the login's control socket")?;
        // Its replacement is unsafe, for types that do not own the descriptor they
        // name. `ControlReader` owns its one for as long as it exists.
        #[allow(deprecated)]
        let mut reader = tokio::io::unix::AsyncFd::with_interest(
            ControlReader { fd: read_fd },
            tokio::io::Interest::READABLE,
        )
        .context("failed to watch the login's control socket")?;
        let hello = recv_when_ready(&mut reader).await?;
        if !matches!(hello.message, ExecutorResponse::HelloAck) {
            anyhow::bail!("the login's executor did not start");
        }
        let (event_tx, mut event_rx) = mpsc::unbounded_channel::<RemoteForwardEvent>();
        let (in_use, mut unused) = oneshot::channel();
        let inner = Arc::new(ExecutorClientInner {
            writer: Mutex::new(ControlWriter { fd: control }),
            pending: Mutex::new(HashMap::new()),
            remote_forwards: Mutex::new(HashMap::new()),
            next_request_id: AtomicU64::new(1),
            next_forward_token: AtomicU64::new(1),
            child: Mutex::new(None),
            _in_use: Some(in_use),
        });
        let client = Arc::downgrade(&inner);
        tokio::spawn(async move {
            loop {
                let packet = tokio::select! {
                    packet = recv_when_ready(&mut reader) => packet,
                    _ = &mut unused => break,
                };
                let Some(client) = client.upgrade() else {
                    break;
                };
                match packet {
                    Ok(packet) => {
                        if !client.accept(packet, &event_tx) {
                            break;
                        }
                    }
                    Err(err) => {
                        debug!("control channel of a login closed: {err:#}");
                        client.fail_pending();
                        break;
                    }
                }
            }
        });
        let client = Arc::downgrade(&inner);
        tokio::spawn(async move {
            while let Some(event) = event_rx.recv().await {
                let Some(client) = client.upgrade() else {
                    break;
                };
                if let Err(err) = dispatch_remote_forward_event(&client, event).await {
                    warn!("failed to handle executor remote-forward event: {err:#}");
                }
            }
        });
        Ok(Self { inner })
    }

    #[cfg(test)]
    pub fn inert_for_tests() -> Result<Self> {
        let (reader_fd, writer_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .context("failed to create inert executor control socket")?;
        set_cloexec(&reader_fd)?;
        set_cloexec(&writer_fd)?;
        drop(reader_fd);
        Ok(Self {
            inner: Arc::new(ExecutorClientInner {
                writer: Mutex::new(ControlWriter { fd: writer_fd }),
                pending: Mutex::new(HashMap::new()),
                remote_forwards: Mutex::new(HashMap::new()),
                next_request_id: AtomicU64::new(1),
                next_forward_token: AtomicU64::new(1),
                child: Mutex::new(None),
                _in_use: None,
            }),
        })
    }

    pub async fn start_process(&self, request: ProcessRequest) -> Result<ServiceStream> {
        let (parent_stream, child_fd) = unix_service_channel()?;
        let request_id = self.inner.next_request_id();
        let response = self
            .inner
            .request(
                ExecutorRequest::StartProcess {
                    request_id,
                    request,
                },
                Some(child_fd),
            )
            .await?;
        match response {
            ExecutorResponse::RequestOk { .. } => Ok(parent_stream),
            ExecutorResponse::RequestErr { message, .. } => Err(anyhow!(
                "executor failed to start process session: {message}"
            )),
            other => Err(anyhow!(
                "unexpected executor response to process request: {other:?}"
            )),
        }
    }

    pub async fn start_sftp(&self) -> Result<ServiceStream> {
        let (parent_stream, child_fd) = unix_service_channel()?;
        let request_id = self.inner.next_request_id();
        let response = self
            .inner
            .request(ExecutorRequest::StartSftp { request_id }, Some(child_fd))
            .await?;
        match response {
            ExecutorResponse::RequestOk { .. } => Ok(parent_stream),
            ExecutorResponse::RequestErr { message, .. } => {
                Err(anyhow!("executor failed to start SFTP session: {message}"))
            }
            other => Err(anyhow!(
                "unexpected executor response to SFTP request: {other:?}"
            )),
        }
    }

    pub async fn connect_tcp(&self, host: String, port: u16) -> Result<ServiceStream> {
        let (parent_stream, child_fd) = unix_service_channel()?;
        let request_id = self.inner.next_request_id();
        let response = self
            .inner
            .request(
                ExecutorRequest::ConnectTcp {
                    request_id,
                    host,
                    port,
                },
                Some(child_fd),
            )
            .await?;
        match response {
            ExecutorResponse::RequestOk { .. } => Ok(parent_stream),
            ExecutorResponse::RequestErr { message, .. } => Err(anyhow!(
                "executor failed to connect outbound TCP stream: {message}"
            )),
            other => Err(anyhow!(
                "unexpected executor response to direct-tcpip request: {other:?}"
            )),
        }
    }

    pub async fn start_remote_forward(
        &self,
        session_handle: server::Handle,
        connected_address: String,
        bind_address: String,
        bind_port: u16,
    ) -> Result<StartedRemoteForward> {
        let request_id = self.inner.next_request_id();
        let token = self.inner.next_forward_token();
        let response = self
            .inner
            .request(
                ExecutorRequest::StartRemoteForward {
                    request_id,
                    token,
                    bind_address,
                    bind_port,
                },
                None,
            )
            .await?;

        match response {
            ExecutorResponse::RequestOk {
                detail: ResponseDetail::BoundPort(bound_port),
                ..
            } => {
                let registration = RemoteForwardRegistration {
                    session_handle,
                    connected: Some((connected_address, u32::from(bound_port))),
                };
                self.inner
                    .remote_forwards
                    .lock()
                    .unwrap()
                    .insert(token, registration);
                Ok(StartedRemoteForward {
                    token,
                    bound_port: u32::from(bound_port),
                })
            }
            ExecutorResponse::RequestErr { message, .. } => {
                Err(anyhow!("executor failed to bind remote forward: {message}"))
            }
            other => Err(anyhow!(
                "unexpected executor response to remote-forward request: {other:?}"
            )),
        }
    }

    /// Make a socket that leads to the agent of this client. The answer is its token.
    pub async fn start_agent(&self, session_handle: server::Handle) -> Result<u64> {
        let token = self.inner.next_forward_token();
        // Before the socket is there, so that no connection comes too early.
        self.redirect_agent(token, session_handle);
        let request_id = self.inner.next_request_id();
        let request = ExecutorRequest::StartAgent { request_id, token };
        match self.inner.request(request, None).await {
            Ok(ExecutorResponse::RequestOk { .. }) => Ok(token),
            other => {
                self.inner.remote_forwards.lock().unwrap().remove(&token);
                match other? {
                    ExecutorResponse::RequestErr { message, .. } => Err(anyhow!(message)),
                    other => Err(anyhow!("unexpected executor response: {other:?}")),
                }
            }
        }
    }

    /// From now on it leads to the agent of another client.
    pub fn redirect_agent(&self, token: u64, session_handle: server::Handle) {
        let registration = RemoteForwardRegistration {
            session_handle,
            connected: None,
        };
        let mut registrations = self.inner.remote_forwards.lock().unwrap();
        registrations.insert(token, registration);
    }

    pub async fn cancel_agent(&self, token: u64) -> Result<()> {
        self.inner.remote_forwards.lock().unwrap().remove(&token);
        let request_id = self.inner.next_request_id();
        let request = ExecutorRequest::CancelAgent { request_id, token };
        self.inner.request(request, None).await.map(|_| ())
    }

    pub async fn cancel_remote_forward(&self, token: u64) -> Result<()> {
        self.inner.remote_forwards.lock().unwrap().remove(&token);
        let request_id = self.inner.next_request_id();
        let response = self
            .inner
            .request(
                ExecutorRequest::CancelRemoteForward { request_id, token },
                None,
            )
            .await?;
        match response {
            ExecutorResponse::RequestOk { .. } => Ok(()),
            ExecutorResponse::RequestErr { message, .. } => Err(anyhow!(
                "executor failed to cancel remote forward: {message}"
            )),
            other => Err(anyhow!(
                "unexpected executor response to cancel-remote-forward request: {other:?}"
            )),
        }
    }
}

#[cfg(unix)]
impl ExecutorClientInner {
    fn next_request_id(&self) -> u64 {
        self.next_request_id.fetch_add(1, Ordering::Relaxed)
    }

    fn next_forward_token(&self) -> u64 {
        self.next_forward_token.fetch_add(1, Ordering::Relaxed)
    }

    /// Pass on one message of the executor. False when nobody can take more.
    fn accept(
        &self,
        packet: TransportPacket<ExecutorResponse>,
        event_tx: &mpsc::UnboundedSender<RemoteForwardEvent>,
    ) -> bool {
        match packet.message {
            ExecutorResponse::RequestOk { request_id, .. }
            | ExecutorResponse::RequestErr { request_id, .. } => {
                if let Some(tx) = self.pending.lock().unwrap().remove(&request_id) {
                    let _ = tx.send(packet);
                }
            }
            ExecutorResponse::RemoteForwardIncoming {
                token,
                originator_address,
                originator_port,
            } => {
                let Some(stream_fd) = packet.attached_fd else {
                    warn!(
                        "executor reported a forwarded connection for token {token} without a socket fd"
                    );
                    return true;
                };
                return event_tx
                    .send(RemoteForwardEvent {
                        token,
                        originator_address,
                        originator_port,
                        stream_fd,
                    })
                    .is_ok();
            }
            ExecutorResponse::HelloAck => {
                warn!("received unexpected executor hello acknowledgement");
            }
        }
        true
    }

    fn fail_pending(&self) {
        for (_, tx) in self.pending.lock().unwrap().drain() {
            let _ = tx.send(TransportPacket {
                message: ExecutorResponse::RequestErr {
                    request_id: 0,
                    message: "executor control channel closed".to_string(),
                },
                attached_fd: None,
            });
        }
    }

    async fn request(
        &self,
        request: ExecutorRequest,
        attached_fd: Option<OwnedFd>,
    ) -> Result<ExecutorResponse> {
        Ok(self.request_packet(request, attached_fd).await?.message)
    }

    async fn request_packet(
        &self,
        request: ExecutorRequest,
        attached_fd: Option<OwnedFd>,
    ) -> Result<TransportPacket<ExecutorResponse>> {
        let request_id = request_id(&request)
            .ok_or_else(|| anyhow!("executor request does not carry a request id"))?;
        let (tx, rx) = oneshot::channel();
        self.pending.lock().unwrap().insert(request_id, tx);

        if let Err(err) = self.writer.lock().unwrap().send(&request, attached_fd) {
            self.pending.lock().unwrap().remove(&request_id);
            return Err(err);
        }

        rx.await
            .map_err(|_| anyhow!("executor control channel dropped the response"))
    }
}

#[cfg(unix)]
impl Drop for ExecutorClientInner {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.lock().unwrap().take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

// ─── Unix ExecutorState (runs inside the child executor process) ──────────────

/// Start an executor that becomes the user before it does anything else.
#[cfg(unix)]
fn open_login(approved: Approved, exec_mode: ExecMode) -> Result<(ResponseDetail, OwnedFd)> {
    let Approved {
        account,
        limits,
        chroot,
    } = approved;
    let (control, child_fd) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::empty(),
    )
    .context("failed to create the login's control socket")?;
    set_cloexec(&control)?;
    set_cloexec(&child_fd)?;
    let search = if account.uid.is_root() {
        "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
    } else {
        "/usr/local/bin:/usr/bin:/bin:/usr/local/sbin:/usr/sbin:/sbin"
    };
    // Our `scp` for the old protocol, for a system that has no other.
    let own = std::env::current_exe()
        .ok()
        .and_then(|program| Some(program.parent()?.join("bin")))
        .filter(|own| own.is_absolute() && own.join("scp").exists())
        .map_or_else(String::new, |own| format!(":{}", own.display()));
    // The running program, even when an upgrade has replaced its file: a newer
    // one may speak another control protocol.
    let running = PathBuf::from("/proc/self/exe");
    let program = if running.exists() || running.is_symlink() {
        running
    } else {
        executor_program(None)?.into()
    };
    let mut command = Command::new(program);
    command
        .arg("--internal-executor")
        .arg("--internal-user")
        .arg(&account.name);
    if let Some(chroot) = &chroot {
        command.arg("--internal-chroot").arg(chroot);
    }
    let mut child = command
        .env_clear()
        .env("PATH", format!("{search}{own}"))
        .current_dir("/")
        .stdin(Stdio::from(child_fd))
        .spawn()
        .context("failed to start the login's executor")?;
    tokio::spawn(async move {
        let _ = child.wait().await;
    });
    let seen = match &chroot {
        Some(chroot) => chroot.join(account.home.strip_prefix("/").unwrap_or(&account.home)),
        None => account.home.clone(),
    };
    let home_dir = if seen.is_dir() {
        account.home.clone()
    } else {
        PathBuf::from("/")
    };
    let hello = ExecutorRequest::Hello(ExecutorHello {
        home_dir,
        shell: account.shell.clone(),
        exec_mode,
        login_shell: true,
        limits: limits.clone(),
        env: [
            ("HOME", account.home.display().to_string()),
            ("USER", account.name.clone()),
            ("LOGNAME", account.name.clone()),
            ("SHELL", account.shell.display().to_string()),
        ]
        .map(|(name, value)| (name.to_string(), value))
        .into(),
    });
    let mut writer = ControlWriter { fd: control };
    writer.send(&hello, None)?;
    let detail = ResponseDetail::Login {
        home_dir: account.home,
        shell: account.shell,
        limits,
    };
    Ok((detail, writer.fd))
}

#[cfg(unix)]
fn answer_request(
    writer: &Mutex<ControlWriter>,
    request_id: u64,
    result: Result<ResponseDetail>,
) -> Result<()> {
    let response = match result {
        Ok(detail) => ExecutorResponse::RequestOk { request_id, detail },
        Err(err) => ExecutorResponse::RequestErr {
            request_id,
            message: format!("{err:#}"),
        },
    };
    writer.lock().unwrap().send(&response, None)
}

#[cfg(unix)]
impl ExecutorState {
    fn hello(&self) -> Result<&ExecutorHello> {
        if self.accounts.is_some() {
            anyhow::bail!("this executor runs nothing itself");
        }
        self.hello
            .as_ref()
            .ok_or_else(|| anyhow!("executor received a request before startup completed"))
    }

    fn accounts(&self) -> Result<Arc<AccountPolicy>> {
        self.accounts
            .clone()
            .ok_or_else(|| anyhow!("this executor decides about no logins"))
    }

    /// Once, before the process that asks reads the network. After that it may be
    /// somebody else who asks, for a policy that approves their key.
    fn manage_accounts(&mut self, accounts: AccountPolicy) -> Result<()> {
        if self.accounts.is_some() {
            anyhow::bail!("the settings of an executor cannot be changed");
        }
        self.accounts = Some(Arc::new(accounts));
        Ok(())
    }

    fn send_response(
        &self,
        response: &ExecutorResponse,
        attached_fd: Option<OwnedFd>,
    ) -> Result<()> {
        self.writer.lock().unwrap().send(response, attached_fd)
    }

    fn send_request_result(&self, request_id: u64, result: Result<ResponseDetail>) -> Result<()> {
        answer_request(&self.writer, request_id, result)
    }

    async fn start_process(
        &self,
        mut request: ProcessRequest,
        attached_fd: Option<OwnedFd>,
    ) -> Result<()> {
        let hello = self.hello()?.clone();
        hello.admit(&mut request)?;
        // The process that asks knows only the token, and cannot name another socket.
        if let Some(agent) = request.agent.and_then(|token| self.agents.get(&token)) {
            let path = agent.path.display().to_string();
            request.env.insert("SSH_AUTH_SOCK".to_string(), path);
        }
        let Some(service_fd) = attached_fd else {
            anyhow::bail!("missing Unix service stream for process request");
        };
        let service_stream = unix_stream_from_fd(service_fd)?;

        if request.pty.is_some() {
            start_pty_process_service(hello, request, service_stream).await
        } else {
            start_piped_process_service(hello, request, service_stream).await
        }
    }

    async fn start_sftp(&self, attached_fd: Option<OwnedFd>) -> Result<()> {
        let hello = self.hello()?.clone();
        hello.limits.check_sftp()?;
        let Some(service_fd) = attached_fd else {
            anyhow::bail!("missing Unix service stream for SFTP request");
        };
        let stream = unix_stream_from_fd(service_fd)?;
        let sftp = LocalSftp::new(hello.home_dir);
        tokio::spawn(async move {
            russh_sftp::server::run(stream, sftp).await;
        });
        Ok(())
    }

    async fn connect_tcp(
        &self,
        host: String,
        port: u16,
        attached_fd: Option<OwnedFd>,
    ) -> Result<()> {
        self.hello()?.limits.check_open(&host, port)?;
        let Some(service_fd) = attached_fd else {
            anyhow::bail!("missing Unix service stream for direct-tcpip request");
        };
        let stream = unix_stream_from_fd(service_fd)?;
        let target = TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("failed to connect to {host}:{port}"))?;
        tokio::spawn(async move {
            if let Err(err) = proxy_byte_streams(stream, target).await {
                debug!("executor direct-tcpip proxy ended: {err:#}");
            }
        });
        Ok(())
    }

    async fn start_remote_forward(
        &mut self,
        token: u64,
        bind_address: String,
        bind_port: u16,
    ) -> Result<u16> {
        let bind_address = self
            .hello()?
            .limits
            .listen_address(&bind_address, bind_port)?;
        let listener = ForwardListener::bind(bind_address, bind_port)
            .await
            .with_context(|| format!("failed to bind remote forward {bind_address}:{bind_port}"))?;
        let bound_port = listener
            .port()
            .context("failed to inspect remote-forward listener address")?;
        let writer = Arc::clone(&self.writer);

        let task = tokio::spawn(async move {
            loop {
                let (stream, origin) = match listener.accept().await {
                    Ok(accepted) => accepted,
                    Err(err) => {
                        debug!("executor remote-forward accept loop ended: {err}");
                        break;
                    }
                };

                let std_stream = match stream.into_std() {
                    Ok(stream) => stream,
                    Err(err) => {
                        debug!("failed to extract remote-forward socket fd: {err}");
                        continue;
                    }
                };
                let response = ExecutorResponse::RemoteForwardIncoming {
                    token,
                    originator_address: origin.ip().to_string(),
                    originator_port: u32::from(origin.port()),
                };
                let attached_fd: OwnedFd = std_stream.into();

                if let Err(err) = writer.lock().unwrap().send(&response, Some(attached_fd)) {
                    debug!("failed to report remote-forward connection to parent: {err:#}");
                    break;
                }
            }
        });

        if let Some(existing) = self.remote_forwards.insert(token, task) {
            existing.abort();
        }

        Ok(bound_port)
    }

    fn start_agent(&mut self, token: u64) -> Result<()> {
        if !self.hello()?.limits.agent {
            anyhow::bail!("agent forwarding is not allowed for this login");
        }
        let socket = AgentSocket::start(token, Arc::clone(&self.writer))?;
        self.agents.insert(token, socket);
        Ok(())
    }

    fn cancel_remote_forward(&mut self, token: u64) -> Result<()> {
        let Some(task) = self.remote_forwards.remove(&token) else {
            anyhow::bail!("unknown remote-forward token {token}");
        };
        task.abort();
        Ok(())
    }
}

// ─── Unix control channel recv/send ──────────────────────────────────────────

#[cfg(unix)]
impl AsRawFd for ControlReader {
    fn as_raw_fd(&self) -> std::os::fd::RawFd {
        self.fd.as_raw_fd()
    }
}

/// Receive without blocking the thread. The socket stays a blocking one,
/// because the writer shares its settings.
#[cfg(unix)]
async fn recv_when_ready<T>(
    reader: &mut tokio::io::unix::AsyncFd<ControlReader>,
) -> Result<TransportPacket<T>>
where
    T: for<'de> Deserialize<'de>,
{
    loop {
        let mut ready = reader.readable_mut().await?;
        match ready.get_inner_mut().recv_with(RecvFlags::DONTWAIT) {
            Err(err)
                if err.downcast_ref::<rustix::io::Errno>() == Some(&rustix::io::Errno::AGAIN) =>
            {
                ready.clear_ready();
            }
            result => return result,
        }
    }
}

#[cfg(unix)]
impl ControlReader {
    fn recv<T>(&mut self) -> Result<TransportPacket<T>>
    where
        T: for<'de> Deserialize<'de>,
    {
        self.recv_with(RecvFlags::empty())
    }

    fn recv_with<T>(&mut self, flags: RecvFlags) -> Result<TransportPacket<T>>
    where
        T: for<'de> Deserialize<'de>,
    {
        let mut buffer = vec![0_u8; MAX_CONTROL_MESSAGE_SIZE];
        let mut cmsg_space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
        let mut ancillary = RecvAncillaryBuffer::new(&mut cmsg_space);
        let mut iov = [IoSliceMut::new(&mut buffer)];
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let recv_flags = flags | RecvFlags::CMSG_CLOEXEC;
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let recv_flags = flags;
        let message = recvmsg(&self.fd, &mut iov, &mut ancillary, recv_flags)
            .context("failed to receive executor control message")?;

        if message.bytes == 0 {
            anyhow::bail!("executor control channel reached EOF");
        }
        if message.flags.contains(ReturnFlags::CTRUNC) {
            anyhow::bail!("executor control ancillary data was truncated");
        }

        let mut attached_fd = None;
        let mut saw_extra_fd = false;
        let bytes_read = message.bytes;
        for cmsg in ancillary.drain() {
            if let RecvAncillaryMessage::ScmRights(fds) = cmsg {
                for fd in fds {
                    #[cfg(not(any(target_os = "linux", target_os = "android")))]
                    set_cloexec(&fd)?;
                    if attached_fd.is_none() {
                        attached_fd = Some(fd);
                    } else {
                        saw_extra_fd = true;
                        drop(fd);
                    }
                }
            }
        }

        if saw_extra_fd {
            anyhow::bail!("executor control message carried more than one attached fd");
        }

        let decoded = decode_message(
            &buffer[..bytes_read],
            "failed to decode executor control message",
        )?;

        Ok(TransportPacket {
            message: decoded,
            attached_fd,
        })
    }
}

#[cfg(unix)]
impl ControlWriter {
    fn send<T: Serialize>(&mut self, message: &T, attached_fd: Option<OwnedFd>) -> Result<()> {
        let payload = encode_message(message, "failed to encode executor control message")?;
        // The other side would get a part of it, and end.
        if payload.len() > MAX_CONTROL_MESSAGE_SIZE {
            anyhow::bail!(
                "executor control message of {} bytes is too long",
                payload.len()
            );
        }
        let iov = [IoSlice::new(&payload)];

        if let Some(fd) = attached_fd {
            let raw_fd = fd.as_raw_fd();
            let cmsgs = [ControlMessage::ScmRights(&[raw_fd])];
            sendmsg::<()>(self.fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None)
                .context("failed to send executor control message with fd")?;
        } else {
            sendmsg::<()>(self.fd.as_raw_fd(), &iov, &[], MsgFlags::empty(), None)
                .context("failed to send executor control message")?;
        }

        Ok(())
    }
}

// ─── Unix dispatch of incoming remote-forward connections ────────────────────

#[cfg(unix)]
async fn dispatch_remote_forward_event(
    inner: &ExecutorClientInner,
    event: RemoteForwardEvent,
) -> Result<()> {
    let registration = inner
        .remote_forwards
        .lock()
        .unwrap()
        .get(&event.token)
        .cloned()
        .ok_or_else(|| anyhow!("unknown remote-forward token {}", event.token))?;

    let Some((connected_address, connected_port)) = registration.connected else {
        let stream = unix_stream_from_fd(event.stream_fd)?;
        // The client may be slow, or gone. Other connections do not wait for it.
        tokio::spawn(async move {
            match registration.session_handle.channel_open_agent().await {
                Ok(channel) => {
                    let _ = proxy_byte_streams(channel.into_stream(), stream).await;
                }
                Err(err) => debug!("the client's agent cannot be reached: {err}"),
            }
        });
        return Ok(());
    };
    let stream = tcp_stream_from_fd(event.stream_fd)?;
    let channel = registration
        .session_handle
        .channel_open_forwarded_tcpip(
            connected_address,
            connected_port,
            event.originator_address,
            event.originator_port,
        )
        .await
        .context("failed to open forwarded-tcpip channel")?;

    tokio::spawn(async move {
        if let Err(err) = proxy_byte_streams(channel.into_stream(), stream).await {
            debug!("forwarded-tcpip proxy ended: {err:#}");
        }
    });

    Ok(())
}

// ─── Non-Unix (in-process) ExecutorClient ────────────────────────────────────
//
// On Windows (and any other non-Unix platform) there is no separate executor
// process.  Each service request spawns a Tokio task that runs the service
// function directly.  The "service stream" is an in-memory duplex channel.

#[cfg(not(unix))]
struct ExecutorClientInner {
    hello: ExecutorHello,
    next_forward_token: AtomicU64,
    remote_forward_regs: Mutex<HashMap<u64, RemoteForwardRegistration>>,
    remote_forwards: Mutex<HashMap<u64, tokio::task::JoinHandle<()>>>,
}

#[cfg(not(unix))]
#[derive(Clone)]
struct RemoteForwardRegistration {
    session_handle: server::Handle,
    connected_address: String,
    connected_port: u32,
}

#[cfg(not(unix))]
impl ExecutorClient {
    pub fn spawn(
        shell: PathBuf,
        exec_mode: ExecMode,
        home_dir: PathBuf,
        limits: Limits,
        _program_override: Option<OsString>,
    ) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(ExecutorClientInner {
                hello: ExecutorHello {
                    shell,
                    home_dir,
                    exec_mode,
                    login_shell: false,
                    limits,
                    env: BTreeMap::new(),
                },
                next_forward_token: AtomicU64::new(1),
                remote_forward_regs: Mutex::new(HashMap::new()),
                remote_forwards: Mutex::new(HashMap::new()),
            }),
        })
    }

    #[cfg(test)]
    pub fn inert_for_tests() -> Result<Self> {
        Ok(Self {
            inner: Arc::new(ExecutorClientInner {
                hello: ExecutorHello {
                    home_dir: std::env::temp_dir(),
                    shell: PathBuf::from("cmd.exe"),
                    exec_mode: ExecMode::Cmd,
                    login_shell: false,
                    limits: Limits::default(),
                    env: BTreeMap::new(),
                },
                next_forward_token: AtomicU64::new(1),
                remote_forward_regs: Mutex::new(HashMap::new()),
                remote_forwards: Mutex::new(HashMap::new()),
            }),
        })
    }

    pub async fn start_process(&self, mut request: ProcessRequest) -> Result<ServiceStream> {
        let (parent, child) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        let hello = self.inner.hello.clone();
        hello.admit(&mut request)?;
        tokio::spawn(async move {
            let result = if request.pty.is_some() {
                start_pty_process_service(hello, request, child).await
            } else {
                start_piped_process_service(hello, request, child).await
            };
            if let Err(err) = result {
                debug!("process service ended: {err:#}");
            }
        });
        Ok(parent)
    }

    pub async fn start_sftp(&self) -> Result<ServiceStream> {
        self.inner.hello.limits.check_sftp()?;
        let (parent, child) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        let home_dir = self.inner.hello.home_dir.clone();
        tokio::spawn(async move {
            let sftp = LocalSftp::new(home_dir);
            russh_sftp::server::run(child, sftp).await;
        });
        Ok(parent)
    }

    pub async fn connect_tcp(&self, host: String, port: u16) -> Result<ServiceStream> {
        self.inner.hello.limits.check_open(&host, port)?;
        let target = TcpStream::connect((host.as_str(), port))
            .await
            .with_context(|| format!("failed to connect to {host}:{port}"))?;
        let (parent, child) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        tokio::spawn(async move {
            if let Err(err) = proxy_byte_streams(child, target).await {
                debug!("direct-tcpip proxy ended: {err:#}");
            }
        });
        Ok(parent)
    }

    pub async fn start_agent(&self, _session_handle: server::Handle) -> Result<u64> {
        anyhow::bail!("agent forwarding is not supported on this system")
    }

    pub fn redirect_agent(&self, _token: u64, _session_handle: server::Handle) {}

    pub async fn cancel_agent(&self, _token: u64) -> Result<()> {
        Ok(())
    }

    pub async fn start_remote_forward(
        &self,
        session_handle: server::Handle,
        connected_address: String,
        bind_address: String,
        bind_port: u16,
    ) -> Result<StartedRemoteForward> {
        let token = self
            .inner
            .next_forward_token
            .fetch_add(1, Ordering::Relaxed);
        let bind_address = self
            .inner
            .hello
            .limits
            .listen_address(&bind_address, bind_port)?;
        let listener = ForwardListener::bind(bind_address, bind_port)
            .await
            .with_context(|| format!("failed to bind remote forward {bind_address}:{bind_port}"))?;
        let bound_port = listener
            .port()
            .context("failed to inspect remote-forward listener address")?;

        let reg = RemoteForwardRegistration {
            session_handle,
            connected_address,
            connected_port: u32::from(bound_port),
        };
        self.inner
            .remote_forward_regs
            .lock()
            .unwrap()
            .insert(token, reg);

        let inner = Arc::clone(&self.inner);
        let task = tokio::spawn(async move {
            loop {
                let (stream, origin) = match listener.accept().await {
                    Ok(a) => a,
                    Err(err) => {
                        debug!("remote-forward accept ended: {err}");
                        break;
                    }
                };
                let reg = match inner
                    .remote_forward_regs
                    .lock()
                    .unwrap()
                    .get(&token)
                    .cloned()
                {
                    Some(r) => r,
                    None => break,
                };
                tokio::spawn(async move {
                    let channel: russh::Channel<russh::server::Msg> = match reg
                        .session_handle
                        .channel_open_forwarded_tcpip(
                            reg.connected_address,
                            reg.connected_port,
                            origin.ip().to_string(),
                            u32::from(origin.port()),
                        )
                        .await
                    {
                        Ok(c) => c,
                        Err(err) => {
                            debug!("failed to open forwarded-tcpip channel: {err}");
                            return;
                        }
                    };
                    if let Err(err) = proxy_byte_streams(channel.into_stream(), stream).await {
                        debug!("forwarded-tcpip proxy ended: {err:#}");
                    }
                });
            }
        });

        self.inner
            .remote_forwards
            .lock()
            .unwrap()
            .insert(token, task);

        Ok(StartedRemoteForward {
            token,
            bound_port: u32::from(bound_port),
        })
    }

    pub async fn cancel_remote_forward(&self, token: u64) -> Result<()> {
        self.inner
            .remote_forward_regs
            .lock()
            .unwrap()
            .remove(&token);
        if let Some(task) = self.inner.remote_forwards.lock().unwrap().remove(&token) {
            task.abort();
        }
        Ok(())
    }
}

// ─── Service functions (shared between Unix executor process and Windows) ─────

async fn start_pty_process_service<S>(
    hello: ExecutorHello,
    request: ProcessRequest,
    stream: S,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let pty = request
        .pty
        .clone()
        .ok_or_else(|| anyhow!("PTY process request missing PTY settings"))?;
    let shell = hello.shell.clone();
    let cwd = hello.home_dir.clone();
    let env = request.env.clone();
    let command = request.command.clone();

    let mut launch = tokio::task::spawn_blocking(move || -> Result<PtyLaunch> {
        let pty_system = native_pty_system();
        let pair = pty_system
            .openpty(pty.size.into())
            .context("failed to open PTY")?;
        #[cfg(target_os = "linux")]
        if !pty.modes.is_empty() {
            let path = pair.master.tty_name().context("PTY has no name")?;
            apply_terminal_modes(&path, &pty.modes).context("failed to set the terminal modes")?;
        }

        let mut builder = CommandBuilder::new(&shell);
        builder.cwd(&cwd);
        for (key, value) in env {
            builder.env(key, value);
        }
        #[cfg(unix)]
        if let Some(path) = pair.master.tty_name() {
            builder.env("SSH_TTY", path);
        }
        if let Some(command) = command {
            builder.arg(hello.exec_mode.command_flag());
            builder.arg(command);
        } else if hello.starts_login_shell() {
            builder.arg("-l");
        }

        let child = pair
            .slave
            .spawn_command(builder)
            .context("failed to spawn PTY child")?;
        let killer = child.clone_killer();
        let reader = pair
            .master
            .try_clone_reader()
            .context("failed to clone PTY reader")?;
        let writer = pair
            .master
            .take_writer()
            .context("failed to take PTY writer")?;
        #[cfg(unix)]
        let process_group = pair.master.process_group_leader();
        #[cfg(not(unix))]
        let process_group: Option<i32> = None;

        Ok(PtyLaunch {
            master: pair.master,
            reader,
            writer,
            child,
            killer,
            process_group,
        })
    })
    .await
    .context("PTY spawn task failed")??;

    let (mut stream_read, mut stream_write) = tokio::io::split(stream);
    let (output_tx, mut output_rx) = mpsc::channel::<ProcessOutput>(OUTPUT_QUEUE_CHUNKS);
    let (exit_tx, mut exit_rx) = oneshot::channel::<u32>();
    let (control_tx, control_rx) = mpsc::channel::<PtyControl>(INPUT_QUEUE_CHUNKS);
    let control_close_tx = control_tx.clone();

    #[cfg(target_os = "linux")]
    let terminal = launch.master.tty_name();
    thread::spawn(move || run_pty_reader(launch.reader, output_tx));
    let control = thread::spawn(move || {
        run_pty_control(
            control_rx,
            launch.master,
            launch.writer,
            launch.killer,
            launch.process_group,
        )
    });
    thread::spawn(move || {
        let code = launch
            .child
            .wait()
            .map(|status| status.exit_code())
            .unwrap_or(255);
        let _ = exit_tx.send(code);
    });

    tokio::spawn(async move {
        let mut input_task = Some(tokio::spawn(async move {
            let _ = handle_pty_service_input(&mut stream_read, control_tx).await;
        }));

        let mut child_exit = None;
        let mut output_closed = false;

        loop {
            #[cfg(windows)]
            if child_exit.is_some() {
                break;
            }

            #[cfg(not(windows))]
            if output_closed && child_exit.is_some() {
                break;
            }

            tokio::select! {
                maybe_output = output_rx.recv(), if !output_closed => {
                    match maybe_output {
                        Some(output) => {
                            if send_session_message(&mut stream_write, &output).await.is_err() {
                                break;
                            }
                        }
                        None => output_closed = true,
                    }
                }
                result = &mut exit_rx, if child_exit.is_none() => {
                    child_exit = Some(result.unwrap_or(255));
                    // Windows pseudocon output can stay open after the shell exits.
                    // Closing the PTY control side here lets the reader unwind so
                    // the SSH session can deliver exit-status/close promptly.
                    // The queue can be full, and the exit status must not wait.
                    let close_tx = control_close_tx.clone();
                    tokio::spawn(async move {
                        let _ = close_tx.send(PtyControl::Close).await;
                    });
                    if let Some(task) = input_task.take() {
                        task.abort();
                        let _ = task.await;
                    }
                }
            }
        }

        if let Some(code) = child_exit {
            let _ = send_session_message(&mut stream_write, &ProcessOutput::ExitStatus(code)).await;
        }
        let _ = stream_write.shutdown().await;
        if let Some(task) = input_task.take() {
            task.abort();
            let _ = task.await;
        }
        #[cfg(target_os = "linux")]
        if let Some(terminal) = terminal
            && output_closed
            && child_exit.is_some()
        {
            release_pty_input(&terminal, control).await;
        }
        #[cfg(not(target_os = "linux"))]
        drop(control);
    });

    Ok(())
}

/// End the control thread of a terminal that no program has open. Its write to
/// a full terminal does not return on Linux, and would keep the thread and the
/// terminal. The thread returns the master, so the name is not used again before
/// the handle is dropped.
#[cfg(target_os = "linux")]
async fn release_pty_input(
    terminal: &std::path::Path,
    control: thread::JoinHandle<Box<dyn MasterPty + Send>>,
) {
    use std::os::unix::fs::OpenOptionsExt;

    // Input still queued is limited, and each flush lets more of it through.
    for _ in 0..500 {
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        if control.is_finished() {
            return;
        }
        let flushed = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags((OFlag::O_NOCTTY | OFlag::O_NONBLOCK).bits())
            .open(terminal)
            .and_then(|terminal| {
                rustix::termios::tcflush(&terminal, rustix::termios::QueueSelector::IFlush)
                    .map_err(Into::into)
            });
        if let Err(err) = flushed {
            warn!("failed to flush {}: {err}", terminal.display());
            return;
        }
    }
    warn!("input of {} is still blocked", terminal.display());
}

async fn start_piped_process_service<S>(
    hello: ExecutorHello,
    request: ProcessRequest,
    stream: S,
) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut process = Command::new(&hello.shell);
    process.current_dir(&hello.home_dir);
    process.stdin(Stdio::piped());
    process.stdout(Stdio::piped());
    process.stderr(Stdio::piped());
    process.kill_on_drop(true);

    for (key, value) in request.env {
        process.env(key, value);
    }

    if let Some(command) = request.command {
        process.arg(hello.exec_mode.command_flag());
        process.arg(command);
    } else if hello.starts_login_shell() {
        process.arg("-l");
    }

    let mut child = process.spawn().context("failed to spawn child process")?;
    let pid = child.id().context("child process has no pid")?;
    let stdin = child.stdin.take().context("missing child stdin")?;
    let stdout = child.stdout.take().context("missing child stdout")?;
    let stderr = child.stderr.take().context("missing child stderr")?;
    let (mut stream_read, mut stream_write) = tokio::io::split(stream);
    let (output_tx, mut output_rx) = mpsc::channel::<ProcessOutput>(OUTPUT_QUEUE_CHUNKS);
    let (exit_tx, mut exit_rx) = oneshot::channel::<u32>();

    // On non-Unix we use a kill channel to signal the wait task because we
    // can't send POSIX signals directly.
    let (kill_tx, mut kill_rx) = mpsc::channel::<()>(1);
    let input_kill_tx = kill_tx.clone();
    let outer_kill_tx = kill_tx;
    #[cfg(unix)]
    let _ = &outer_kill_tx;

    tokio::spawn(read_process_stream(
        stdout,
        ProcessStream::Stdout,
        output_tx.clone(),
    ));
    tokio::spawn(read_process_stream(
        stderr,
        ProcessStream::Stderr,
        output_tx,
    ));
    tokio::spawn(async move {
        tokio::select! {
            result = child.wait() => {
                let code = result.map(exit_status_code).unwrap_or(255);
                let _ = exit_tx.send(code);
            }
            _ = kill_rx.recv() => {
                let _ = child.start_kill();
                let code = child.wait().await.map(exit_status_code).unwrap_or(255);
                let _ = exit_tx.send(code);
            }
        }
    });

    tokio::spawn(async move {
        let input_task = tokio::spawn(async move {
            let _ = handle_piped_service_input(pid, input_kill_tx, &mut stream_read, stdin).await;
        });

        let mut child_exit = None;
        let mut output_closed = false;

        loop {
            if output_closed && child_exit.is_some() {
                break;
            }

            tokio::select! {
                maybe_output = output_rx.recv(), if !output_closed => {
                    match maybe_output {
                        Some(output) => {
                            if send_session_message(&mut stream_write, &output).await.is_err() {
                                #[cfg(unix)]
                                let _ = send_signal_to_pid(pid, Signal::SIGKILL);
                                #[cfg(not(unix))]
                                let _ = outer_kill_tx.try_send(());
                                break;
                            }
                        }
                        None => output_closed = true,
                    }
                }
                result = &mut exit_rx, if child_exit.is_none() => {
                    child_exit = Some(result.unwrap_or(255));
                }
            }
        }

        if let Some(code) = child_exit {
            let _ = send_session_message(&mut stream_write, &ProcessOutput::ExitStatus(code)).await;
        }
        let _ = stream_write.shutdown().await;
        input_task.abort();
        let _ = input_task.await;
    });

    Ok(())
}

async fn handle_pty_service_input<R>(
    reader: &mut R,
    control_tx: mpsc::Sender<PtyControl>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    while let Some(message) = read_session_message(reader).await? {
        match message {
            ProcessInput::Data(data) => {
                if control_tx.send(PtyControl::Write(data)).await.is_err() {
                    break;
                }
            }
            ProcessInput::Signal(signal) => {
                let _ = control_tx.send(PtyControl::Signal(signal)).await;
            }
            ProcessInput::Resize(size) => {
                let _ = control_tx.send(PtyControl::Resize(size.into())).await;
            }
            ProcessInput::Eof => {
                let _ = control_tx.send(PtyControl::Eof).await;
            }
            ProcessInput::Close => {
                let _ = control_tx.send(PtyControl::Close).await;
                break;
            }
        }
    }

    let _ = control_tx.send(PtyControl::Close).await;
    Ok(())
}

async fn handle_piped_service_input<R>(
    pid: u32,
    kill_tx: mpsc::Sender<()>,
    reader: &mut R,
    stdin: ChildStdin,
) -> Result<()>
where
    R: AsyncRead + Unpin,
{
    #[cfg(unix)]
    let _ = &kill_tx;
    // Only dropping the pipe closes it; ChildStdin::shutdown() does not.
    let mut stdin = Some(stdin);

    while let Some(message) = read_session_message(reader).await? {
        match message {
            ProcessInput::Data(data) => {
                // A program may close its input and run on, so signals and the
                // client's close still have to be read.
                if let Some(pipe) = stdin.as_mut()
                    && pipe.write_all(&data).await.is_err()
                {
                    stdin = None;
                }
            }
            ProcessInput::Signal(signal) => {
                #[cfg(unix)]
                let _ = send_signal_to_pid(pid, signal.into());
                #[cfg(not(unix))]
                let _ = (pid, signal); // signals are not supported on non-Unix
            }
            ProcessInput::Eof => {
                stdin = None;
            }
            ProcessInput::Close => {
                #[cfg(unix)]
                let _ = send_signal_to_pid(pid, Signal::SIGKILL);
                #[cfg(not(unix))]
                let _ = kill_tx.try_send(());
                break;
            }
            ProcessInput::Resize(_) => {}
        }
    }

    Ok(())
}

async fn read_session_message<R, T>(reader: &mut R) -> Result<Option<T>>
where
    R: AsyncRead + Unpin,
    T: for<'de> Deserialize<'de>,
{
    let length = match reader.read_u32().await {
        Ok(length) => length as usize,
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(err) => return Err(err).context("failed to read session message length"),
    };

    if length > MAX_SESSION_MESSAGE_SIZE {
        anyhow::bail!("session message length {length} exceeds the maximum supported size");
    }

    let mut buffer = vec![0_u8; length];
    reader
        .read_exact(&mut buffer)
        .await
        .context("failed to read session message body")?;
    let message = decode_message(&buffer, "failed to decode session message")?;
    Ok(Some(message))
}

async fn send_session_message<W, T>(writer: &mut W, message: &T) -> Result<()>
where
    W: AsyncWrite + Unpin,
    T: Serialize,
{
    let payload = encode_message(message, "failed to encode session message")?;
    let length = u32::try_from(payload.len()).context("session message too large")?;
    writer.write_u32(length).await?;
    writer.write_all(&payload).await?;
    Ok(())
}

async fn read_process_stream<R>(
    mut stream: R,
    which: ProcessStream,
    output_tx: mpsc::Sender<ProcessOutput>,
) where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut buffer = vec![0_u8; 8192];
    loop {
        match stream.read(&mut buffer).await {
            Ok(0) => break,
            Ok(read) => {
                let chunk = buffer[..read].to_vec();
                let message = match which {
                    ProcessStream::Stdout => ProcessOutput::Stdout(chunk),
                    ProcessStream::Stderr => ProcessOutput::Stderr(chunk),
                };
                if output_tx.send(message).await.is_err() {
                    break;
                }
            }
            Err(err) => {
                debug!("process stream read ended: {err}");
                break;
            }
        }
    }
}

/// Set the modes that the client asked for before the child sees the terminal.
/// Modes without a Linux equivalent are ignored, as RFC 4254 allows.
#[cfg(target_os = "linux")]
fn apply_terminal_modes(path: &std::path::Path, modes: &[(u8, u32)]) -> Result<()> {
    use rustix::termios::{
        ControlModes, InputModes, LocalModes, OptionalActions, OutputModes, SpecialCodeIndex,
        tcgetattr, tcsetattr,
    };
    use std::os::unix::fs::OpenOptionsExt;

    let terminal = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::fcntl::OFlag::O_NOCTTY.bits())
        .open(path)?;
    let mut settings = tcgetattr(&terminal)?;
    for &(code, value) in modes {
        let on = value != 0;
        let special = match code {
            1 => Some(SpecialCodeIndex::VINTR),
            2 => Some(SpecialCodeIndex::VQUIT),
            3 => Some(SpecialCodeIndex::VERASE),
            4 => Some(SpecialCodeIndex::VKILL),
            5 => Some(SpecialCodeIndex::VEOF),
            6 => Some(SpecialCodeIndex::VEOL),
            7 => Some(SpecialCodeIndex::VEOL2),
            8 => Some(SpecialCodeIndex::VSTART),
            9 => Some(SpecialCodeIndex::VSTOP),
            10 => Some(SpecialCodeIndex::VSUSP),
            12 => Some(SpecialCodeIndex::VREPRINT),
            13 => Some(SpecialCodeIndex::VWERASE),
            14 => Some(SpecialCodeIndex::VLNEXT),
            16 => Some(SpecialCodeIndex::VSWTC),
            18 => Some(SpecialCodeIndex::VDISCARD),
            _ => None,
        };
        if let Some(index) = special {
            // 255 disables a character, which Linux writes as 0.
            settings.special_codes[index] = match u8::try_from(value) {
                Ok(255) | Err(_) => 0,
                Ok(character) => character,
            };
            continue;
        }
        match code {
            30 => settings.input_modes.set(InputModes::IGNPAR, on),
            31 => settings.input_modes.set(InputModes::PARMRK, on),
            32 => settings.input_modes.set(InputModes::INPCK, on),
            33 => settings.input_modes.set(InputModes::ISTRIP, on),
            34 => settings.input_modes.set(InputModes::INLCR, on),
            35 => settings.input_modes.set(InputModes::IGNCR, on),
            36 => settings.input_modes.set(InputModes::ICRNL, on),
            37 => settings.input_modes.set(InputModes::IUCLC, on),
            38 => settings.input_modes.set(InputModes::IXON, on),
            39 => settings.input_modes.set(InputModes::IXANY, on),
            40 => settings.input_modes.set(InputModes::IXOFF, on),
            41 => settings.input_modes.set(InputModes::IMAXBEL, on),
            42 => settings.input_modes.set(InputModes::IUTF8, on),
            50 => settings.local_modes.set(LocalModes::ISIG, on),
            51 => settings.local_modes.set(LocalModes::ICANON, on),
            52 => settings.local_modes.set(LocalModes::XCASE, on),
            53 => settings.local_modes.set(LocalModes::ECHO, on),
            54 => settings.local_modes.set(LocalModes::ECHOE, on),
            55 => settings.local_modes.set(LocalModes::ECHOK, on),
            56 => settings.local_modes.set(LocalModes::ECHONL, on),
            57 => settings.local_modes.set(LocalModes::NOFLSH, on),
            58 => settings.local_modes.set(LocalModes::TOSTOP, on),
            59 => settings.local_modes.set(LocalModes::IEXTEN, on),
            60 => settings.local_modes.set(LocalModes::ECHOCTL, on),
            61 => settings.local_modes.set(LocalModes::ECHOKE, on),
            62 => settings.local_modes.set(LocalModes::PENDIN, on),
            70 => settings.output_modes.set(OutputModes::OPOST, on),
            71 => settings.output_modes.set(OutputModes::OLCUC, on),
            72 => settings.output_modes.set(OutputModes::ONLCR, on),
            73 => settings.output_modes.set(OutputModes::OCRNL, on),
            74 => settings.output_modes.set(OutputModes::ONOCR, on),
            75 => settings.output_modes.set(OutputModes::ONLRET, on),
            90 | 91 if on => {
                settings.control_modes.remove(ControlModes::CSIZE);
                settings.control_modes.insert(if code == 90 {
                    ControlModes::CS7
                } else {
                    ControlModes::CS8
                });
            }
            92 => settings.control_modes.set(ControlModes::PARENB, on),
            93 => settings.control_modes.set(ControlModes::PARODD, on),
            // A speed of 0 would hang the line up.
            128 if on => settings.set_input_speed(value)?,
            129 if on => settings.set_output_speed(value)?,
            _ => debug!("ignored terminal mode {code}"),
        }
    }
    tcsetattr(&terminal, OptionalActions::Now, &settings)?;
    Ok(())
}

fn run_pty_reader(mut reader: Box<dyn Read + Send>, output_tx: mpsc::Sender<ProcessOutput>) {
    let mut buffer = vec![0_u8; 8192];
    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => {
                if output_tx
                    .blocking_send(ProcessOutput::Stdout(buffer[..read].to_vec()))
                    .is_err()
                {
                    break;
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => {
                debug!("PTY reader ended: {err}");
                break;
            }
        }
    }
}

fn run_pty_control(
    mut control_rx: mpsc::Receiver<PtyControl>,
    master: Box<dyn MasterPty + Send>,
    writer: Box<dyn Write + Send>,
    mut killer: Box<dyn ChildKiller + Send + Sync>,
    process_group: Option<i32>,
) -> Box<dyn MasterPty + Send> {
    let mut writer = Some(writer);

    while let Some(message) = control_rx.blocking_recv() {
        match message {
            PtyControl::Write(data) => {
                if let Some(writer) = writer.as_mut()
                    && (writer.write_all(&data).is_err() || writer.flush().is_err())
                {
                    break;
                }
            }
            PtyControl::Resize(size) => {
                let _ = master.resize(size);
            }
            PtyControl::Signal(signal) => {
                #[cfg(unix)]
                if let Some(group) = process_group {
                    let _ = send_signal_to_process_group(group, signal.into());
                }
                #[cfg(not(unix))]
                let _ = (process_group, signal); // POSIX signals not supported on non-Unix
            }
            PtyControl::Eof => {
                writer.take();
            }
            PtyControl::Close => {
                writer.take();
                let _ = killer.kill();
                break;
            }
        }
    }
    master
}

async fn proxy_byte_streams<A, B>(mut left: A, mut right: B) -> Result<()>
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    tokio::io::copy_bidirectional(&mut left, &mut right)
        .await
        .map(|_| ())
        .map_err(Into::into)
}

// ─── Unix-only helper functions ───────────────────────────────────────────────

#[cfg(unix)]
fn unix_service_channel() -> Result<(UnixStream, OwnedFd)> {
    let (parent, child) = StdUnixStream::pair().context("failed to create Unix service stream")?;
    let parent = unix_stream_from_std(parent)?;
    Ok((parent, child.into()))
}

#[cfg(unix)]
fn set_cloexec(fd: &OwnedFd) -> Result<()> {
    let current_flags = fcntl(fd, FcntlArg::F_GETFD)
        .context("failed to read file descriptor close-on-exec flags")?;
    let updated_flags = FdFlag::from_bits_truncate(current_flags) | FdFlag::FD_CLOEXEC;
    fcntl(fd, FcntlArg::F_SETFD(updated_flags))
        .context("failed to set file descriptor close-on-exec flag")?;
    Ok(())
}

#[cfg(unix)]
fn unix_stream_from_fd(fd: OwnedFd) -> Result<UnixStream> {
    let stream = StdUnixStream::from(fd);
    unix_stream_from_std(stream)
}

#[cfg(unix)]
fn unix_stream_from_std(stream: StdUnixStream) -> Result<UnixStream> {
    stream
        .set_nonblocking(true)
        .context("failed to mark Unix stream non-blocking")?;
    UnixStream::from_std(stream).context("failed to adopt Unix stream into Tokio")
}

#[cfg(unix)]
fn tcp_stream_from_fd(fd: OwnedFd) -> Result<TcpStream> {
    let stream = std::net::TcpStream::from(fd);
    stream
        .set_nonblocking(true)
        .context("failed to mark TCP stream non-blocking")?;
    TcpStream::from_std(stream).context("failed to adopt TCP stream into Tokio")
}

// ─── Signal mapping (Unix-only) ───────────────────────────────────────────────

#[cfg(unix)]
impl From<ExecutorSignal> for Signal {
    fn from(value: ExecutorSignal) -> Self {
        match value {
            ExecutorSignal::Abrt => Signal::SIGABRT,
            ExecutorSignal::Alrm => Signal::SIGALRM,
            ExecutorSignal::Fpe => Signal::SIGFPE,
            ExecutorSignal::Hup => Signal::SIGHUP,
            ExecutorSignal::Ill => Signal::SIGILL,
            ExecutorSignal::Int => Signal::SIGINT,
            ExecutorSignal::Kill => Signal::SIGKILL,
            ExecutorSignal::Pipe => Signal::SIGPIPE,
            ExecutorSignal::Quit => Signal::SIGQUIT,
            ExecutorSignal::Segv => Signal::SIGSEGV,
            ExecutorSignal::Term => Signal::SIGTERM,
            ExecutorSignal::Usr1 => Signal::SIGUSR1,
        }
    }
}

pub fn map_signal(signal: &Sig) -> Option<ExecutorSignal> {
    match signal {
        Sig::ABRT => Some(ExecutorSignal::Abrt),
        Sig::ALRM => Some(ExecutorSignal::Alrm),
        Sig::FPE => Some(ExecutorSignal::Fpe),
        Sig::HUP => Some(ExecutorSignal::Hup),
        Sig::ILL => Some(ExecutorSignal::Ill),
        Sig::INT => Some(ExecutorSignal::Int),
        Sig::KILL => Some(ExecutorSignal::Kill),
        Sig::PIPE => Some(ExecutorSignal::Pipe),
        Sig::QUIT => Some(ExecutorSignal::Quit),
        Sig::SEGV => Some(ExecutorSignal::Segv),
        Sig::TERM => Some(ExecutorSignal::Term),
        Sig::USR1 => Some(ExecutorSignal::Usr1),
        Sig::Custom(_) => None,
    }
}

#[cfg(unix)]
fn send_signal_to_pid(pid: u32, signal: Signal) -> Result<()> {
    let pid = i32::try_from(pid).context("child pid too large")?;
    kill(Pid::from_raw(pid), signal).context("failed to signal child")
}

#[cfg(unix)]
fn send_signal_to_process_group(group: i32, signal: Signal) -> Result<()> {
    killpg(Pid::from_raw(group), signal).context("failed to signal child process group")
}

// ─── Exit status helper ───────────────────────────────────────────────────────

#[cfg(unix)]
fn exit_status_code(status: std::process::ExitStatus) -> u32 {
    use std::os::unix::process::ExitStatusExt;

    status
        .code()
        .map(|code| code as u32)
        .or_else(|| status.signal().map(|signal| 128 + signal as u32))
        .unwrap_or(255)
}

#[cfg(not(unix))]
fn exit_status_code(status: std::process::ExitStatus) -> u32 {
    status.code().map(|code| code as u32).unwrap_or(255)
}

// ─── Misc helpers ─────────────────────────────────────────────────────────────

#[cfg(unix)]
fn executor_program(program_override: Option<OsString>) -> Result<OsString> {
    if let Some(program) = program_override {
        return Ok(program);
    }

    std::env::current_exe()
        .map(|path| path.into_os_string())
        .context("failed to resolve current executable for executor spawn")
}

#[cfg(unix)]
fn request_id(request: &ExecutorRequest) -> Option<u64> {
    match request {
        ExecutorRequest::Hello(_) | ExecutorRequest::Accounts(_) => None,
        ExecutorRequest::CheckKey { request_id, .. }
        | ExecutorRequest::OpenLogin { request_id, .. }
        | ExecutorRequest::StartProcess { request_id, .. }
        | ExecutorRequest::StartSftp { request_id }
        | ExecutorRequest::ConnectTcp { request_id, .. }
        | ExecutorRequest::StartRemoteForward { request_id, .. }
        | ExecutorRequest::CancelRemoteForward { request_id, .. }
        | ExecutorRequest::StartAgent { request_id, .. }
        | ExecutorRequest::CancelAgent { request_id, .. } => Some(*request_id),
    }
}

// ─── Internal types ───────────────────────────────────────────────────────────

struct PtyLaunch {
    master: Box<dyn MasterPty + Send>,
    reader: Box<dyn Read + Send>,
    writer: Box<dyn Write + Send>,
    child: Box<dyn PtyChild + Send + Sync>,
    killer: Box<dyn ChildKiller + Send + Sync>,
    process_group: Option<i32>,
}

enum PtyControl {
    Write(Vec<u8>),
    Resize(PtySize),
    Signal(ExecutorSignal),
    Eof,
    Close,
}

enum ProcessStream {
    Stdout,
    Stderr,
}

impl From<SerializablePtySize> for PtySize {
    fn from(value: SerializablePtySize) -> Self {
        Self {
            rows: value.rows,
            cols: value.cols,
            pixel_width: value.pixel_width,
            pixel_height: value.pixel_height,
        }
    }
}

// ─── Tests ────────────────────────────────────────────────────────────────────

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[cfg(unix)]
    use std::fs::File;

    fn shell_process(
        command: &str,
        pty: Option<SerializablePtyRequest>,
    ) -> (ExecutorHello, ProcessRequest) {
        (
            ExecutorHello {
                home_dir: PathBuf::from("/tmp"),
                shell: PathBuf::from("/bin/sh"),
                exec_mode: ExecMode::ShellCommand,
                login_shell: false,
                limits: Limits::default(),
                env: BTreeMap::new(),
            },
            ProcessRequest {
                pty,
                env: BTreeMap::from([("PATH".to_string(), "/usr/bin:/bin".to_string())]),
                command: Some(command.to_string()),
                agent: None,
            },
        )
    }

    async fn output_until_exit<R: AsyncRead + Unpin>(stream: &mut R) -> (String, u32) {
        let mut text = Vec::new();
        loop {
            match read_session_message::<_, ProcessOutput>(stream)
                .await
                .unwrap()
            {
                Some(ProcessOutput::Stdout(data) | ProcessOutput::Stderr(data)) => {
                    text.extend(data);
                }
                Some(ProcessOutput::ExitStatus(code)) => {
                    return (String::from_utf8_lossy(&text).into_owned(), code);
                }
                None => panic!("stream ended without an exit status"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn blocked_terminal_input_ends_with_the_program() {
        let pty = SerializablePtyRequest {
            term: "xterm".to_string(),
            size: SerializablePtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            },
            // No echo, no line editing.
            modes: vec![(53, 0), (51, 0)],
        };
        let (hello, request) = shell_process("tty; sleep 1; exit 5", Some(pty));
        let (client, service) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        let (mut from_program, mut to_program) = tokio::io::split(client);
        start_pty_process_service(hello, request, service)
            .await
            .unwrap();
        let input = tokio::spawn(async move {
            let message = ProcessInput::Data(vec![0; 32 * 1024]);
            while send_session_message(&mut to_program, &message)
                .await
                .is_ok()
            {}
        });

        let (text, code) = output_until_exit(&mut from_program).await;
        assert_eq!(code, 5);
        let terminal = PathBuf::from(text.trim());
        assert!(terminal.starts_with("/dev/pts"), "{text:?}");
        // The name goes when the last descriptor of the master is closed.
        for _ in 0..100 {
            if !terminal.exists() {
                input.abort();
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        panic!("{} is still open", terminal.display());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn requested_terminal_modes_reach_the_child() {
        let pty = SerializablePtyRequest {
            term: "xterm".to_string(),
            size: SerializablePtySize {
                rows: 24,
                cols: 80,
                pixel_width: 0,
                pixel_height: 0,
            },
            // Interrupt on ^X, no suspend character, no echo, raw input; the
            // last one is not a Linux mode.
            modes: vec![(1, 24), (10, 255), (53, 0), (51, 0), (15, 1)],
        };
        let (hello, request) = shell_process("stty -a", Some(pty));
        let (mut client, service) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        start_pty_process_service(hello, request, service)
            .await
            .unwrap();
        let (text, code) = output_until_exit(&mut client).await;
        assert_eq!(code, 0, "{text}");
        for expected in ["intr = ^X;", "susp = <undef>;", "-echo ", "-icanon"] {
            assert!(text.contains(expected), "missing {expected:?} in {text}");
        }
    }

    #[tokio::test]
    async fn a_stalled_client_stops_the_process() {
        let dir = tempfile::TempDir::new().unwrap();
        let progress = dir.path().join("progress");
        // One byte is recorded for each 64 KiB block written.
        let (hello, request) = shell_process(
            &format!(
                "i=0; while [ $i -lt 256 ]; do head -c 65536 /dev/zero; printf x >> {}; i=$((i+1)); done",
                progress.display()
            ),
            None,
        );
        let (mut client, service) = tokio::io::duplex(4096);
        start_piped_process_service(hello, request, service)
            .await
            .unwrap();
        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
        let written = std::fs::metadata(&progress).map_or(0, |file| file.len());
        assert!(
            written < 16,
            "{written} blocks were buffered for a stalled client"
        );

        let (text, code) = output_until_exit(&mut client).await;
        assert_eq!((text.len(), code), (256 * 65536, 0));
    }

    #[cfg(unix)]
    #[test]
    fn rejects_control_messages_with_multiple_attached_fds() {
        let (read_fd, write_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .unwrap();
        let mut reader = ControlReader { fd: read_fd };

        let (mut first_peer, first) = StdUnixStream::pair().unwrap();
        let (mut second_peer, second) = StdUnixStream::pair().unwrap();
        let payload = encode_message(
            &ExecutorRequest::Hello(ExecutorHello {
                home_dir: PathBuf::from("/tmp"),
                shell: PathBuf::from("/bin/bash"),
                exec_mode: ExecMode::ShellLogin,
                login_shell: false,
                limits: Limits::default(),
                env: BTreeMap::new(),
            }),
            "failed to encode executor control message",
        )
        .unwrap();
        let iov = [IoSlice::new(&payload)];
        let rights = [first.as_raw_fd(), second.as_raw_fd()];
        let cmsgs = [ControlMessage::ScmRights(&rights)];

        sendmsg::<()>(write_fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None).unwrap();

        match reader.recv::<ExecutorRequest>() {
            Ok(_) => panic!("control message with multiple attached fds unexpectedly succeeded"),
            Err(err) => assert!(err.to_string().contains("more than one attached fd")),
        }

        drop(first);
        drop(second);
        // A program that another test starts holds them until its exec.
        let limit = Some(std::time::Duration::from_secs(10));
        first_peer.set_read_timeout(limit).unwrap();
        second_peer.set_read_timeout(limit).unwrap();
        let mut byte = [0_u8; 1];
        assert_eq!(
            first_peer.read(&mut byte).unwrap(),
            0,
            "first rejected attached fd leaked"
        );
        assert_eq!(
            second_peer.read(&mut byte).unwrap(),
            0,
            "second rejected attached fd leaked"
        );
    }

    #[cfg(unix)]
    #[test]
    fn received_control_fds_are_close_on_exec() {
        let (read_fd, write_fd) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .unwrap();
        let mut reader = ControlReader { fd: read_fd };

        let attached = File::open("/dev/null").unwrap();
        let payload = encode_message(
            &ExecutorRequest::Hello(ExecutorHello {
                home_dir: PathBuf::from("/tmp"),
                shell: PathBuf::from("/bin/bash"),
                exec_mode: ExecMode::ShellLogin,
                login_shell: false,
                limits: Limits::default(),
                env: BTreeMap::new(),
            }),
            "failed to encode executor control message",
        )
        .unwrap();
        let iov = [IoSlice::new(&payload)];
        let rights = [attached.as_raw_fd()];
        let cmsgs = [ControlMessage::ScmRights(&rights)];

        sendmsg::<()>(write_fd.as_raw_fd(), &iov, &cmsgs, MsgFlags::empty(), None).unwrap();

        let packet = reader.recv::<ExecutorRequest>().unwrap();
        let received = packet.attached_fd.expect("missing attached fd");
        let flags = fcntl(&received, FcntlArg::F_GETFD).unwrap();
        assert!(
            FdFlag::from_bits_truncate(flags).contains(FdFlag::FD_CLOEXEC),
            "received attached fd was inheritable"
        );
    }

    #[cfg(unix)]
    #[test]
    fn rejects_child_pids_that_do_not_fit_i32() {
        let err = send_signal_to_pid(i32::MAX as u32 + 1, Signal::SIGTERM).unwrap_err();
        assert!(err.to_string().contains("child pid too large"));
    }
}

#[cfg(all(test, windows))]
mod windows_tests {
    use super::*;
    use tokio::time::{Duration, timeout};

    fn windows_whoami_path() -> PathBuf {
        if let Ok(system_root) = std::env::var("SystemRoot") {
            let path = PathBuf::from(system_root).join("System32\\whoami.exe");
            if path.exists() {
                return path;
            }
        }

        PathBuf::from("whoami.exe")
    }

    fn windows_powershell_path() -> PathBuf {
        if let Ok(system_root) = std::env::var("SystemRoot") {
            let path = PathBuf::from(system_root)
                .join("System32\\WindowsPowerShell\\v1.0\\powershell.exe");
            if path.exists() {
                return path;
            }
        }

        PathBuf::from("powershell.exe")
    }

    #[tokio::test]
    async fn pty_process_exit_reports_status_and_closes_stream() {
        let (mut client_stream, service_stream) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        let hello = ExecutorHello {
            home_dir: dirs::home_dir().unwrap(),
            shell: windows_whoami_path(),
            exec_mode: ExecMode::ShellCommand,
            login_shell: false,
            limits: Limits::default(),
            env: BTreeMap::new(),
        };
        let request = ProcessRequest {
            pty: Some(SerializablePtyRequest {
                term: "xterm-256color".to_string(),
                size: SerializablePtySize {
                    rows: 24,
                    cols: 80,
                    pixel_width: 0,
                    pixel_height: 0,
                },
                modes: Vec::new(),
            }),
            env: BTreeMap::new(),
            command: None,
            agent: None,
        };

        start_pty_process_service(hello, request, service_stream)
            .await
            .unwrap();

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        let mut outputs = Vec::new();
        let mut saw_eof = false;

        while tokio::time::Instant::now() < deadline {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            match timeout(
                remaining.min(Duration::from_secs(2)),
                read_session_message::<_, ProcessOutput>(&mut client_stream),
            )
            .await
            {
                Ok(Ok(Some(message))) => {
                    if let ProcessOutput::Stdout(data) = &message
                        && data.windows(4).any(|window| window == b"\x1b[6n")
                    {
                        send_session_message(
                            &mut client_stream,
                            &ProcessInput::Data(b"\x1b[1;1R".to_vec()),
                        )
                        .await
                        .unwrap();
                    }
                    outputs.push(message);
                }
                Ok(Ok(None)) => {
                    saw_eof = true;
                    break;
                }
                Ok(Err(err)) => panic!("failed to read PTY process output: {err:#}"),
                Err(_) => continue,
            }
        }

        assert!(
            saw_eof,
            "PTY process did not close the service stream after exit; received outputs: {outputs:?}"
        );

        assert!(
            outputs
                .iter()
                .any(|message| matches!(message, ProcessOutput::ExitStatus(0))),
            "expected PTY process to report exit status 0, got {outputs:?}"
        );
    }

    #[test]
    fn a_forced_command_keeps_the_variables_of_the_helper() {
        let (mut hello, request) = shell_process("mine", None);
        hello.env = BTreeMap::from([("HOME".to_string(), "/home/a".to_string())]);
        let env = ["HOME", "LD_PRELOAD", "LC_ALL", "SSH_CLIENT"]
            .map(|name| (name.to_string(), "theirs".to_string()));
        let names = |hello: &ExecutorHello| {
            let mut request = request.clone();
            request.env = env.clone().into();
            hello.admit(&mut request).unwrap();
            assert_eq!(request.env["HOME"], "/home/a");
            request.env.into_keys().collect::<Vec<_>>().join(" ")
        };
        assert_eq!(names(&hello), "HOME LC_ALL LD_PRELOAD SSH_CLIENT");
        let mut rules = Rules::default();
        rules.set("ForceCommand", "ls", &["ls"]).unwrap();
        hello.limits = rules.limits(&Limits::default(), KeyOptions::default());
        assert_eq!(names(&hello), "HOME LC_ALL SSH_CLIENT SSH_ORIGINAL_COMMAND");
    }

    #[tokio::test]
    async fn long_names_and_keys_do_not_reach_the_executor() {
        // This client has no executor, so a request that is sent fails.
        let client = ExecutorClient::inert_for_tests().unwrap();
        let peer = IpAddr::from([127, 0, 0, 1]);
        for (user, key) in [("a".repeat(100_000), 32), ("admin".to_string(), 100_000)] {
            let refused = client.check_key(&user, peer, vec![0; key]).await.unwrap();
            assert!(refused.unwrap().contains("too long"));
        }
        assert!(client.check_key("admin", peer, vec![0; 32]).await.is_err());

        let (sender, _receiver) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .unwrap();
        let mut writer = ControlWriter { fd: sender };
        let long = "a".repeat(MAX_CONTROL_MESSAGE_SIZE);
        let refused = writer.send(&long, None).unwrap_err();
        assert!(refused.to_string().contains("too long"));
    }

    #[test]
    fn the_policy_for_logins_is_set_once() {
        let (control, _other) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .unwrap();
        let mut state = ExecutorState {
            writer: Arc::new(Mutex::new(ControlWriter { fd: control })),
            hello: None,
            accounts: None,
            used_sessions: Arc::default(),
            remote_forwards: HashMap::new(),
            agents: HashMap::new(),
        };
        let policy = |file: &str| AccountPolicy {
            rules: Rules {
                keys_files: Some(vec![file.to_string()]),
                ..Rules::default()
            },
            blocks: Vec::new(),
            limits: Limits::default(),
            strict_modes: true,
            required_rsa_size: 1024,
            max_size: 1,
            max_entries: 1,
            shell: None,
        };
        state.manage_accounts(policy("mine")).unwrap();
        assert!(state.manage_accounts(policy("/tmp/theirs")).is_err());
        assert_eq!(
            state.accounts().unwrap().rules.keys_files,
            Some(vec!["mine".to_string()])
        );
    }

    #[tokio::test]
    async fn an_adopted_executor_ends_with_its_last_client() {
        let (control, executor) = socketpair(
            AddressFamily::Unix,
            SockType::SeqPacket,
            None,
            SockFlag::empty(),
        )
        .unwrap();
        let mut writer = ControlWriter {
            fd: executor.try_clone().unwrap(),
        };
        writer.send(&ExecutorResponse::HelloAck, None).unwrap();
        let client = ExecutorClient::adopt(control).await.unwrap();
        let second = client.clone();
        drop(client);
        let read = |flags| {
            rustix::net::recv(&executor, &mut [0_u8; 8][..], flags).map(|(_, length)| length)
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(
            read(RecvFlags::DONTWAIT).unwrap_err(),
            rustix::io::Errno::AGAIN
        );
        drop(second);
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(read(RecvFlags::DONTWAIT), Ok(0));
    }

    #[tokio::test]
    async fn powershell_exec_mode_runs_exec_requests() {
        let (mut client_stream, service_stream) = tokio::io::duplex(MAX_SESSION_MESSAGE_SIZE);
        let hello = ExecutorHello {
            home_dir: dirs::home_dir().unwrap(),
            shell: windows_powershell_path(),
            exec_mode: ExecMode::PowerShell,
            login_shell: false,
            limits: Limits::default(),
            env: BTreeMap::new(),
        };
        let request = ProcessRequest {
            pty: None,
            env: BTreeMap::new(),
            command: Some("cmd /c echo executor-ok".to_string()),
            agent: None,
        };

        start_piped_process_service(hello, request, service_stream)
            .await
            .unwrap();

        let mut stdout = Vec::new();
        let mut stderr = Vec::new();
        let mut exit_status = None;

        while let Some(message) = read_session_message::<_, ProcessOutput>(&mut client_stream)
            .await
            .unwrap()
        {
            match message {
                ProcessOutput::Stdout(data) => stdout.extend_from_slice(&data),
                ProcessOutput::Stderr(data) => stderr.extend_from_slice(&data),
                ProcessOutput::ExitStatus(code) => exit_status = Some(code),
            }
        }

        assert_eq!(exit_status, Some(0));
        assert_eq!(String::from_utf8(stdout).unwrap(), "executor-ok\r\n");
        assert!(stderr.is_empty(), "unexpected stderr: {stderr:?}");
    }

    #[tokio::test]
    async fn localhost_is_both_loopback_addresses() {
        let listener = ForwardListener::bind("localhost", 0).await.unwrap();
        let port = listener.port().unwrap();
        let accepting = tokio::spawn(async move {
            for _ in 0..2 {
                let (_, from) = listener.accept().await.unwrap();
                assert!(from.ip().is_loopback());
            }
        });
        TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        TcpStream::connect(("::1", port)).await.unwrap();
        accepting.await.unwrap();

        let one = ForwardListener::bind("127.0.0.1", 0).await.unwrap();
        let port = one.port().unwrap();
        assert!(TcpStream::connect(("::1", port)).await.is_err());
        let all = ForwardListener::bind("", 0).await.unwrap();
        let port = all.port().unwrap();
        for address in ["127.0.0.1", "::1"] {
            TcpStream::connect((address, port)).await.unwrap();
        }
    }
}
