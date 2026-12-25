use std::fmt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use log::LevelFilter;
use serde::{Deserialize, Serialize};

use crate::admission::PenaltyPolicy;
#[cfg(unix)]
use crate::rules::MatchBlock;
use crate::rules::{Limits, forwarding};

pub const SAMPLE_CONFIG: &str = "\
# narrowd sample config
# single-user SSH daemon
Port 2222
ListenAddress 0.0.0.0

HostKey ~/.config/narrowd/ssh_host_ed25519_key
AuthorizedKeysFile ~/.ssh/authorized_keys

Shell /bin/bash
ExecMode shell-login
PermitTTY yes
PermitExec yes

Subsystem sftp internal-sftp
AllowTcpForwarding yes
AllowRemoteForwarding yes
GatewayPorts no

# Public exposure hardening defaults
MaxUnauthConnectionsGlobal 16
MaxUnauthConnectionsPerIp 3
MaxUnauthConnectionsPerSubnet 8
NewConnectionsPerMinutePerIp 12
NewConnectionsBurstPerIp 4
LoginGraceTime 15s
ClientBannerTimeout 5s
KexStartTimeout 5s
MaxAuthTries 4
AuthRejectionTime 2s
PerSourcePenalties authfail:5s grace-exceeded:10s crash:10s max:1h
PerSourceNetBlockSize 32:64
ServerVersion ssh
InactivityTimeout 15m
KeepaliveInterval 30s
KeepaliveMax 3
ChannelBufferSize 32
EventBufferSize 16
WindowSize 1048576
MaximumPacketSize 32768
NoDelay yes
AuthorizedKeysMaxSize 256KiB
AuthorizedKeysMaxEntries 128
AuthorizedKeysReloadInterval 2s

LogLevel info
";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LogLevel {
    Error,
    Warn,
    Info,
    Debug,
    Trace,
}

impl LogLevel {
    pub fn parse(input: &str) -> Result<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "error" => Ok(Self::Error),
            "warn" | "warning" => Ok(Self::Warn),
            "info" => Ok(Self::Info),
            "debug" => Ok(Self::Debug),
            "trace" => Ok(Self::Trace),
            other => bail!("unsupported LogLevel value: {other}"),
        }
    }

    pub fn to_level_filter(self) -> LevelFilter {
        match self {
            Self::Error => LevelFilter::Error,
            Self::Warn => LevelFilter::Warn,
            Self::Info => LevelFilter::Info,
            Self::Debug => LevelFilter::Debug,
            Self::Trace => LevelFilter::Trace,
        }
    }
}

impl fmt::Display for LogLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::Error => "error",
            Self::Warn => "warn",
            Self::Info => "info",
            Self::Debug => "debug",
            Self::Trace => "trace",
        };
        write!(f, "{text}")
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum ExecMode {
    ShellLogin,
    ShellCommand,
    PowerShell,
    Cmd,
}

impl ExecMode {
    pub fn parse(input: &str) -> Result<Self> {
        match input.trim().to_ascii_lowercase().as_str() {
            "shell-login" | "login-shell" => Ok(Self::ShellLogin),
            "shell-command" | "command-shell" | "shell" => Ok(Self::ShellCommand),
            "powershell" | "pwsh" => Ok(Self::PowerShell),
            "cmd" | "cmd.exe" => Ok(Self::Cmd),
            other => bail!("unsupported ExecMode value: {other}"),
        }
    }

    pub fn default_for_current_platform() -> Self {
        if cfg!(windows) {
            Self::PowerShell
        } else {
            Self::ShellLogin
        }
    }

    pub fn command_flag(self) -> &'static str {
        match self {
            Self::ShellLogin => "-lc",
            Self::ShellCommand => "-c",
            Self::PowerShell => "-Command",
            Self::Cmd => "/C",
        }
    }

    fn validate_shell(self, shell: &Path) -> Result<()> {
        let shell_name = shell
            .file_stem()
            .and_then(|value| value.to_str())
            .map(|value| value.to_ascii_lowercase());

        match self {
            Self::PowerShell => {
                if !matches!(shell_name.as_deref(), Some("powershell" | "pwsh")) {
                    bail!(
                        "ExecMode powershell requires Shell to point to powershell.exe or pwsh, got {}",
                        shell.display()
                    );
                }
            }
            Self::Cmd => {
                if !matches!(shell_name.as_deref(), Some("cmd")) {
                    bail!(
                        "ExecMode cmd requires Shell to point to cmd.exe, got {}",
                        shell.display()
                    );
                }
            }
            Self::ShellLogin | Self::ShellCommand => {}
        }

        Ok(())
    }
}

impl fmt::Display for ExecMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let text = match self {
            Self::ShellLogin => "shell-login",
            Self::ShellCommand => "shell-command",
            Self::PowerShell => "powershell",
            Self::Cmd => "cmd",
        };
        write!(f, "{text}")
    }
}

/// OpenSSH's default. The library refuses shorter keys whatever is set.
pub const LEAST_RSA_SIZE: u32 = 1024;
const MAX_KNOCK_OPEN_TIME: Duration = Duration::from_secs(24 * 60 * 60);

#[derive(Clone, Debug)]
pub struct AppConfig {
    pub listen_address: String,
    pub port: u16,
    /// Those that exist are used. The first is made if none can be used.
    pub host_keys: Vec<PathBuf>,
    pub host_certificates: Vec<PathBuf>,
    /// In bits, for host keys, the keys of users and their authorities.
    pub required_rsa_size: u32,
    /// The keys of the daemon's own user, unless `accounts` is set.
    pub authorized_keys_file: PathBuf,
    /// Set for root: every local user can log in, as with OpenSSH.
    #[cfg(unix)]
    pub accounts: Option<crate::executor::AccountPolicy>,
    pub shell: PathBuf,
    pub exec_mode: ExecMode,
    pub permit_tty: bool,
    pub permit_exec: bool,
    pub sftp_enabled: bool,
    pub allow_tcp_forwarding: bool,
    pub allow_remote_forwarding: bool,
    pub allow_agent_forwarding: bool,
    pub gateway_ports: bool,
    pub max_unauth_connections_global: usize,
    pub max_unauth_connections_per_ip: usize,
    pub max_unauth_connections_per_subnet: usize,
    pub new_connections_per_minute_per_ip: usize,
    pub new_connections_burst_per_ip: usize,
    pub login_grace_time: Duration,
    pub client_banner_timeout: Duration,
    pub kex_start_timeout: Duration,
    pub max_auth_attempts: usize,
    pub auth_rejection_time: Duration,
    /// `MaxStartups`: with `max_unauth_connections_global` as its last number.
    pub startups_begin: usize,
    pub startups_rate: u8,
    /// The part of an address that is one source.
    pub source_prefix_v4: u8,
    pub source_prefix_v6: u8,
    pub penalties: PenaltyPolicy,
    /// Set: the port is closed until one of these keys has signed a knock.
    pub knock_keys_file: Option<PathBuf>,
    /// UDP
    pub knock_port: u16,
    pub knock_open_time: Duration,
    /// All that the daemon says about itself: `SSH-2.0-` and this.
    pub server_version: String,
    pub inactivity_timeout: Duration,
    /// How long a session waits for a client that lost its connection. 0: not at all.
    pub session_resume_time: Duration,
    pub keepalive_interval: Duration,
    pub keepalive_max: usize,
    pub channel_buffer_size: usize,
    pub event_buffer_size: usize,
    pub window_size: u32,
    pub maximum_packet_size: u32,
    pub nodelay: bool,
    pub authorized_keys_max_size: usize,
    pub authorized_keys_max_entries: usize,
    pub authorized_keys_reload_interval: Duration,
    pub log_level: LogLevel,
}

impl AppConfig {
    pub fn load(requested_path: Option<PathBuf>) -> Result<Self> {
        let mut config = Self::defaults()?;
        let config_path = match requested_path {
            Some(path) => Some(expand_home(path)?),
            None => default_config_path()?.filter(|path| path.exists()),
        };

        if let Some(path) = config_path {
            let text = std::fs::read_to_string(&path)
                .with_context(|| format!("failed to read config file {}", path.display()))?;
            config.apply_text(&text, path.parent().unwrap_or(Path::new(".")))?;
        }

        config.validate()?;
        Ok(config)
    }

    pub fn defaults() -> Result<Self> {
        let home = dirs::home_dir().context("unable to determine home directory")?;
        let config_root = dirs::config_dir().unwrap_or_else(|| home.join(".config"));

        #[cfg(unix)]
        let root = nix::unistd::geteuid().is_root();
        #[cfg(not(unix))]
        let root = false;
        let host_keys = if root {
            ["ed25519", "ecdsa", "rsa"]
                .map(|kind| PathBuf::from(format!("/etc/ssh/ssh_host_{kind}_key")))
                .to_vec()
        } else {
            vec![config_root.join("narrowd/ssh_host_ed25519_key")]
        };

        Ok(Self {
            listen_address: "0.0.0.0".to_string(),
            port: 2222,
            host_keys,
            host_certificates: Vec::new(),
            required_rsa_size: LEAST_RSA_SIZE,
            #[cfg(unix)]
            accounts: root.then(|| crate::executor::AccountPolicy {
                rules: crate::rules::Rules::default(),
                blocks: Vec::new(),
                limits: Limits::default(),
                strict_modes: true,
                required_rsa_size: LEAST_RSA_SIZE,
                max_size: 0,
                max_entries: 0,
                shell: None,
            }),
            authorized_keys_file: home.join(".ssh/authorized_keys"),
            shell: PathBuf::from(if cfg!(windows) {
                "powershell.exe"
            } else {
                "/bin/bash"
            }),
            exec_mode: ExecMode::default_for_current_platform(),
            permit_tty: true,
            permit_exec: true,
            sftp_enabled: true,
            allow_tcp_forwarding: true,
            allow_remote_forwarding: true,
            allow_agent_forwarding: true,
            gateway_ports: false,
            max_unauth_connections_global: 16,
            max_unauth_connections_per_ip: 3,
            max_unauth_connections_per_subnet: 8,
            new_connections_per_minute_per_ip: 12,
            new_connections_burst_per_ip: 4,
            login_grace_time: Duration::from_secs(15),
            client_banner_timeout: Duration::from_secs(5),
            kex_start_timeout: Duration::from_secs(5),
            max_auth_attempts: 4,
            auth_rejection_time: Duration::from_secs(2),
            startups_begin: usize::MAX,
            startups_rate: 100,
            source_prefix_v4: 32,
            source_prefix_v6: 64,
            penalties: PenaltyPolicy::default(),
            knock_keys_file: None,
            knock_port: 62201,
            knock_open_time: Duration::from_secs(60),
            server_version: "ssh".to_string(),
            inactivity_timeout: Duration::from_secs(15 * 60),
            session_resume_time: Duration::from_secs(60 * 60),
            keepalive_interval: Duration::from_secs(30),
            keepalive_max: 3,
            channel_buffer_size: 32,
            event_buffer_size: 16,
            window_size: 1_048_576,
            maximum_packet_size: 32_768,
            nodelay: true,
            authorized_keys_max_size: 256 * 1024,
            authorized_keys_max_entries: 128,
            authorized_keys_reload_interval: Duration::from_secs(2),
            log_level: LogLevel::Info,
        })
    }

    fn validate(&mut self) -> Result<()> {
        #[cfg(unix)]
        if let Some(accounts) = &mut self.accounts {
            accounts.required_rsa_size = self.required_rsa_size;
            accounts.max_size = self.authorized_keys_max_size;
            accounts.max_entries = self.authorized_keys_max_entries;
        }
        if self.permit_exec {
            self.exec_mode.validate_shell(&self.shell)?;
        }

        Ok(())
    }

    fn apply_text(&mut self, text: &str, base_dir: &Path) -> Result<()> {
        let mut host_keys = Vec::new();
        for (idx, raw_line) in text.lines().enumerate() {
            let line_number = idx + 1;
            let line = without_comment(raw_line).trim();
            if line.is_empty() {
                continue;
            }

            let mut parts = line.split_whitespace();
            let key = parts.next().unwrap_or_default();
            let values = parts.collect::<Vec<_>>();
            let rest = line[key.len()..].trim();
            if values.is_empty() {
                bail!("missing value for directive {key} on line {line_number}");
            }

            let name = key.to_ascii_lowercase();
            #[cfg(unix)]
            if name == "match" {
                let accounts = self.accounts.as_mut().with_context(|| {
                    format!("Match on line {line_number} needs a daemon that root started")
                })?;
                let block = MatchBlock::parse(&values)
                    .with_context(|| format!("invalid Match on line {line_number}"))?;
                accounts.blocks.push(block);
                continue;
            }
            #[cfg(unix)]
            if let Some(block) = self
                .accounts
                .as_mut()
                .and_then(|accounts| accounts.blocks.last_mut())
            {
                let known = block
                    .rules
                    .set(&name, rest, &values)
                    .with_context(|| format!("invalid {key} on line {line_number}"))?;
                if !known {
                    bail!("{key} on line {line_number} cannot be in a Match block");
                }
                continue;
            }

            match name.as_str() {
                "port" => {
                    self.port = values[0]
                        .parse::<u16>()
                        .with_context(|| format!("invalid Port on line {line_number}"))?;
                }
                "listenaddress" => {
                    self.listen_address = values.join(" ");
                }
                "hostkey" => {
                    host_keys.push(resolve_config_path(&values.join(" "), base_dir)?);
                }
                "hostcertificate" => {
                    self.host_certificates
                        .push(resolve_config_path(&values.join(" "), base_dir)?);
                }
                "authorizedkeysfile" => {
                    #[cfg(unix)]
                    if let Some(accounts) = &mut self.accounts {
                        accounts.rules.set(&name, rest, &values)?;
                        continue;
                    }
                    self.authorized_keys_file = resolve_config_path(&values.join(" "), base_dir)?;
                }
                // One user's daemon lets nobody else in.
                #[cfg(unix)]
                "allowusers" if self.accounts.is_none() => {}
                "strictmodes" => {
                    let _strict = parse_bool(values[0])
                        .with_context(|| format!("invalid StrictModes on line {line_number}"))?;
                    #[cfg(unix)]
                    if let Some(accounts) = &mut self.accounts {
                        accounts.strict_modes = _strict;
                    }
                }
                "shell" => {
                    self.shell = resolve_shell_command_or_path(&values.join(" "), base_dir)?;
                    #[cfg(unix)]
                    if let Some(accounts) = &mut self.accounts {
                        accounts.shell = Some(self.shell.clone());
                    }
                }
                "execmode" => {
                    self.exec_mode = ExecMode::parse(values[0])
                        .with_context(|| format!("invalid ExecMode on line {line_number}"))?;
                }
                "permittty" => {
                    self.permit_tty = parse_bool(values[0])
                        .with_context(|| format!("invalid PermitTTY on line {line_number}"))?;
                }
                "permitexec" => {
                    self.permit_exec = parse_bool(values[0])
                        .with_context(|| format!("invalid PermitExec on line {line_number}"))?;
                }
                "sftpenabled" => {
                    self.sftp_enabled = parse_bool(values[0])
                        .with_context(|| format!("invalid SftpEnabled on line {line_number}"))?;
                }
                "subsystem" => {
                    if values.first().copied() == Some("sftp") {
                        self.sftp_enabled = true;
                    }
                }
                "allowtcpforwarding" => {
                    (self.allow_tcp_forwarding, self.allow_remote_forwarding) =
                        forwarding(values[0]).with_context(|| {
                            format!("invalid AllowTcpForwarding on line {line_number}")
                        })?;
                }
                "allowremoteforwarding" => {
                    self.allow_remote_forwarding = parse_bool(values[0]).with_context(|| {
                        format!("invalid AllowRemoteForwarding on line {line_number}")
                    })?;
                }
                "allowagentforwarding" => {
                    self.allow_agent_forwarding = parse_bool(values[0]).with_context(|| {
                        format!("invalid AllowAgentForwarding on line {line_number}")
                    })?;
                }
                "gatewayports" => {
                    self.gateway_ports = parse_bool(values[0])
                        .with_context(|| format!("invalid GatewayPorts on line {line_number}"))?;
                }
                "maxunauthconnectionsglobal" => {
                    self.max_unauth_connections_global =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid MaxUnauthConnectionsGlobal on line {line_number}")
                        })?;
                }
                "maxunauthconnectionsperip" => {
                    self.max_unauth_connections_per_ip =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid MaxUnauthConnectionsPerIp on line {line_number}")
                        })?;
                }
                "maxunauthconnectionspersubnet" => {
                    self.max_unauth_connections_per_subnet =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid MaxUnauthConnectionsPerSubnet on line {line_number}")
                        })?;
                }
                "newconnectionsperminuteperip" => {
                    self.new_connections_per_minute_per_ip =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid NewConnectionsPerMinutePerIp on line {line_number}")
                        })?;
                }
                "newconnectionsburstperip" => {
                    self.new_connections_burst_per_ip =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid NewConnectionsBurstPerIp on line {line_number}")
                        })?;
                }
                "logingracetime" => {
                    self.login_grace_time = parse_duration(values[0])
                        .with_context(|| format!("invalid LoginGraceTime on line {line_number}"))?;
                }
                "clientbannertimeout" => {
                    self.client_banner_timeout = parse_duration(values[0]).with_context(|| {
                        format!("invalid ClientBannerTimeout on line {line_number}")
                    })?;
                }
                "kexstarttimeout" => {
                    self.kex_start_timeout = parse_duration(values[0]).with_context(|| {
                        format!("invalid KexStartTimeout on line {line_number}")
                    })?;
                }
                "requiredrsasize" => {
                    self.required_rsa_size = values[0]
                        .parse()
                        .ok()
                        .filter(|bits| *bits >= LEAST_RSA_SIZE)
                        .with_context(|| {
                            format!("invalid RequiredRSASize on line {line_number}")
                        })?;
                }
                "maxauthattempts" | "maxauthtries" => {
                    self.max_auth_attempts = values[0]
                        .parse::<usize>()
                        .with_context(|| format!("invalid MaxAuthTries on line {line_number}"))?;
                }
                "authrejectiontime" => {
                    self.auth_rejection_time = parse_duration(values[0]).with_context(|| {
                        format!("invalid AuthRejectionTime on line {line_number}")
                    })?;
                }
                "maxstartups" => {
                    self.parse_max_startups(values[0])
                        .with_context(|| format!("invalid MaxStartups on line {line_number}"))?;
                }
                "persourcepenalties" => {
                    self.parse_penalties(&values).with_context(|| {
                        format!("invalid PerSourcePenalties on line {line_number}")
                    })?;
                }
                "persourcepenaltyexemptlist" => {
                    self.penalties.exempt = values
                        .iter()
                        .flat_map(|value| value.split(','))
                        .filter(|value| !value.is_empty())
                        .map(str::parse)
                        .collect::<Result<_>>()
                        .with_context(|| {
                            format!("invalid PerSourcePenaltyExemptList on line {line_number}")
                        })?;
                }
                "persourcenetblocksize" => {
                    let (v4, v6) = values[0].split_once(':').unwrap_or((values[0], "64"));
                    (self.source_prefix_v4, self.source_prefix_v6) = v4
                        .parse::<u8>()
                        .ok()
                        .zip(v6.parse::<u8>().ok())
                        .filter(|(v4, v6)| *v4 <= 32 && *v6 <= 128)
                        .with_context(|| {
                            format!("invalid PerSourceNetBlockSize on line {line_number}")
                        })?;
                }
                "knockkeysfile" => {
                    self.knock_keys_file = match rest {
                        "none" => None,
                        file => Some(resolve_config_path(file, base_dir)?),
                    };
                }
                "knockport" => {
                    self.knock_port = values[0]
                        .parse()
                        .ok()
                        .filter(|port| *port != 0)
                        .with_context(|| format!("invalid KnockPort on line {line_number}"))?;
                }
                "knockopentime" => {
                    self.knock_open_time = parse_duration(values[0])
                        .ok()
                        .filter(|time| !time.is_zero() && *time <= MAX_KNOCK_OPEN_TIME)
                        .with_context(|| format!("invalid KnockOpenTime on line {line_number}"))?;
                }
                "serverversion" => {
                    // RFC 4253 4.2: printable, no space and no minus sign.
                    let name = values[0];
                    if values.len() != 1
                        || name.len() > 64
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_graphic() && byte != b'-')
                    {
                        bail!("invalid ServerVersion on line {line_number}");
                    }
                    self.server_version = name.to_string();
                }
                "inactivitytimeout" => {
                    self.inactivity_timeout = parse_duration(values[0]).with_context(|| {
                        format!("invalid InactivityTimeout on line {line_number}")
                    })?;
                }
                "sessionresumetime" => {
                    self.session_resume_time = parse_duration(values[0]).with_context(|| {
                        format!("invalid SessionResumeTime on line {line_number}")
                    })?;
                }
                "keepaliveinterval" => {
                    self.keepalive_interval = parse_duration(values[0]).with_context(|| {
                        format!("invalid KeepaliveInterval on line {line_number}")
                    })?;
                }
                "keepalivemax" => {
                    self.keepalive_max = values[0]
                        .parse::<usize>()
                        .with_context(|| format!("invalid KeepaliveMax on line {line_number}"))?;
                }
                "channelbuffersize" => {
                    self.channel_buffer_size = values[0].parse::<usize>().with_context(|| {
                        format!("invalid ChannelBufferSize on line {line_number}")
                    })?;
                }
                "eventbuffersize" => {
                    self.event_buffer_size = values[0].parse::<usize>().with_context(|| {
                        format!("invalid EventBufferSize on line {line_number}")
                    })?;
                }
                "windowsize" => {
                    self.window_size = values[0]
                        .parse::<u32>()
                        .with_context(|| format!("invalid WindowSize on line {line_number}"))?;
                }
                "maximumpacketsize" => {
                    self.maximum_packet_size = values[0].parse::<u32>().with_context(|| {
                        format!("invalid MaximumPacketSize on line {line_number}")
                    })?;
                }
                "nodelay" => {
                    self.nodelay = parse_bool(values[0])
                        .with_context(|| format!("invalid NoDelay on line {line_number}"))?;
                }
                "authorizedkeysmaxsize" => {
                    self.authorized_keys_max_size =
                        parse_byte_size(values[0]).with_context(|| {
                            format!("invalid AuthorizedKeysMaxSize on line {line_number}")
                        })?;
                }
                "authorizedkeysmaxentries" => {
                    self.authorized_keys_max_entries =
                        values[0].parse::<usize>().with_context(|| {
                            format!("invalid AuthorizedKeysMaxEntries on line {line_number}")
                        })?;
                }
                "authorizedkeysreloadinterval" => {
                    self.authorized_keys_reload_interval =
                        parse_duration(values[0]).with_context(|| {
                            format!("invalid AuthorizedKeysReloadInterval on line {line_number}")
                        })?;
                }
                "pubkeyauthentication" => {
                    let enabled = parse_bool(values[0]).with_context(|| {
                        format!("invalid PubkeyAuthentication on line {line_number}")
                    })?;
                    if !enabled {
                        bail!("PubkeyAuthentication no is unsupported");
                    }
                }
                "passwordauthentication" => {
                    let enabled = parse_bool(values[0]).with_context(|| {
                        format!("invalid PasswordAuthentication on line {line_number}")
                    })?;
                    if enabled {
                        bail!("PasswordAuthentication yes is unsupported");
                    }
                }
                "loglevel" => {
                    self.log_level = LogLevel::parse(values[0])
                        .with_context(|| format!("invalid LogLevel on line {line_number}"))?;
                }
                other => {
                    #[cfg(unix)]
                    if let Some(accounts) = &mut self.accounts
                        && accounts
                            .rules
                            .set(other, rest, &values)
                            .with_context(|| format!("invalid {key} on line {line_number}"))?
                    {
                        continue;
                    }
                    bail!("unsupported directive {other} on line {line_number}")
                }
            }
        }

        if !host_keys.is_empty() {
            self.host_keys = host_keys;
        }
        Ok(())
    }
}

impl AppConfig {
    /// What a login may do where no rule for it says something else.
    pub fn limits(&self) -> Limits {
        Limits {
            tty: self.permit_tty,
            exec: self.permit_exec,
            sftp: self.sftp_enabled,
            local_forwarding: self.allow_tcp_forwarding,
            remote_forwarding: self.allow_remote_forwarding,
            agent: self.allow_agent_forwarding,
            gateway_ports: self.gateway_ports,
            ..Limits::default()
        }
    }

    /// `full`, or `begin:rate:full` as in OpenSSH.
    fn parse_max_startups(&mut self, value: &str) -> Result<()> {
        let numbers = value
            .split(':')
            .map(str::parse::<usize>)
            .collect::<Result<Vec<_>, _>>()?;
        let (begin, rate, full) = match numbers[..] {
            [full] => (usize::MAX, 100, full),
            [begin, rate, full] if begin < full && (1..=100).contains(&rate) => (begin, rate, full),
            _ => bail!("expected a number, or begin:rate:full"),
        };
        if full == 0 {
            bail!("nobody could log in");
        }
        self.startups_begin = begin;
        self.startups_rate = rate as u8;
        self.max_unauth_connections_global = full;
        Ok(())
    }

    fn parse_penalties(&mut self, values: &[&str]) -> Result<()> {
        if let [value] = values
            && !value.contains(':')
        {
            self.penalties.enabled = parse_bool(value)?;
            return Ok(());
        }
        for value in values {
            let (name, time) = value
                .split_once(':')
                .with_context(|| format!("{value} is not name:time"))?;
            let time = parse_duration(time)?;
            let target = match name.to_ascii_lowercase().as_str() {
                "authfail" => &mut self.penalties.authentication_failed,
                "grace-exceeded" => &mut self.penalties.grace_exceeded,
                "crash" => &mut self.penalties.protocol_error,
                "max" => &mut self.penalties.max,
                _ => bail!("unknown penalty {name}"),
            };
            *target = time;
        }
        self.penalties.enabled = true;
        // A longer time could not be added to a clock.
        if self.penalties.max > Duration::from_secs(366 * 24 * 60 * 60) {
            bail!("max is longer than a year");
        }
        Ok(())
    }

    /// All settings that are in force, in the form of a config file.
    pub fn describe(&self) -> String {
        let mut lines = vec![
            format!("Port {}", self.port),
            format!("ListenAddress {}", self.listen_address),
        ];
        let mut add = |name: &str, value: String| lines.push(format!("{name} {value}"));
        let yes = |value: bool| if value { "yes" } else { "no" }.to_string();
        let time = |value: Duration| match value.subsec_millis() {
            0 => format!("{}s", value.as_secs()),
            _ => format!("{}ms", value.as_millis()),
        };
        for key in &self.host_keys {
            add("HostKey", key.display().to_string());
        }
        for certificate in &self.host_certificates {
            add("HostCertificate", certificate.display().to_string());
        }
        add("RequiredRSASize", self.required_rsa_size.to_string());
        #[cfg(unix)]
        let accounts = self.accounts.as_ref();
        #[cfg(unix)]
        if let Some(accounts) = accounts {
            add("StrictModes", yes(accounts.strict_modes));
            if let Some(shell) = &accounts.shell {
                add("Shell", shell.display().to_string());
            }
        }
        #[cfg(not(unix))]
        let accounts: Option<()> = None;
        if accounts.is_none() {
            let file = self.authorized_keys_file.display().to_string();
            add("AuthorizedKeysFile", file);
            add("Shell", self.shell.display().to_string());
        }
        let mode = match self.exec_mode {
            ExecMode::ShellLogin => "shell-login",
            ExecMode::ShellCommand => "shell-command",
            ExecMode::PowerShell => "powershell",
            ExecMode::Cmd => "cmd",
        };
        add("ExecMode", mode.to_string());
        add("PermitTTY", yes(self.permit_tty));
        add("PermitExec", yes(self.permit_exec));
        add("SftpEnabled", yes(self.sftp_enabled));
        add("AllowTcpForwarding", yes(self.allow_tcp_forwarding));
        add("AllowRemoteForwarding", yes(self.allow_remote_forwarding));
        add("AllowAgentForwarding", yes(self.allow_agent_forwarding));
        add("GatewayPorts", yes(self.gateway_ports));
        let full = self.max_unauth_connections_global;
        let startups = if self.startups_begin < full {
            format!("{}:{}:{full}", self.startups_begin, self.startups_rate)
        } else {
            full.to_string()
        };
        add("MaxStartups", startups);
        for (name, value) in [
            (
                "MaxUnauthConnectionsPerIp",
                self.max_unauth_connections_per_ip,
            ),
            (
                "MaxUnauthConnectionsPerSubnet",
                self.max_unauth_connections_per_subnet,
            ),
            (
                "NewConnectionsPerMinutePerIp",
                self.new_connections_per_minute_per_ip,
            ),
            (
                "NewConnectionsBurstPerIp",
                self.new_connections_burst_per_ip,
            ),
            ("MaxAuthTries", self.max_auth_attempts),
            ("KeepaliveMax", self.keepalive_max),
            ("ChannelBufferSize", self.channel_buffer_size),
            ("EventBufferSize", self.event_buffer_size),
            ("WindowSize", self.window_size as usize),
            ("MaximumPacketSize", self.maximum_packet_size as usize),
            ("AuthorizedKeysMaxSize", self.authorized_keys_max_size),
            ("AuthorizedKeysMaxEntries", self.authorized_keys_max_entries),
        ] {
            add(name, value.to_string());
        }
        for (name, value) in [
            ("LoginGraceTime", self.login_grace_time),
            ("ClientBannerTimeout", self.client_banner_timeout),
            ("KexStartTimeout", self.kex_start_timeout),
            ("AuthRejectionTime", self.auth_rejection_time),
            ("InactivityTimeout", self.inactivity_timeout),
            ("SessionResumeTime", self.session_resume_time),
            ("KeepaliveInterval", self.keepalive_interval),
            (
                "AuthorizedKeysReloadInterval",
                self.authorized_keys_reload_interval,
            ),
        ] {
            add(name, time(value));
        }
        let penalties = &self.penalties;
        let text = if penalties.enabled {
            format!(
                "authfail:{} grace-exceeded:{} crash:{} max:{}",
                time(penalties.authentication_failed),
                time(penalties.grace_exceeded),
                time(penalties.protocol_error),
                time(penalties.max)
            )
        } else {
            "no".to_string()
        };
        add("PerSourcePenalties", text);
        if !penalties.exempt.is_empty() {
            let networks = penalties.exempt.iter().map(ToString::to_string);
            add(
                "PerSourcePenaltyExemptList",
                networks.collect::<Vec<_>>().join(" "),
            );
        }
        add(
            "PerSourceNetBlockSize",
            format!("{}:{}", self.source_prefix_v4, self.source_prefix_v6),
        );
        let knock_keys = self.knock_keys_file.as_ref();
        add(
            "KnockKeysFile",
            knock_keys.map_or("none".to_string(), |file| file.display().to_string()),
        );
        add("KnockPort", self.knock_port.to_string());
        add("KnockOpenTime", time(self.knock_open_time));
        add("ServerVersion", self.server_version.clone());
        add("NoDelay", yes(self.nodelay));
        add("LogLevel", self.log_level.to_string());
        #[cfg(unix)]
        if let Some(accounts) = accounts {
            let mut rules = accounts.rules.clone();
            rules.keys_files.get_or_insert_with(|| {
                crate::executor::DEFAULT_KEYS_FILES
                    .map(String::from)
                    .to_vec()
            });
            lines.extend(rules.describe());
            // Last, because a block goes on to the next one.
            for block in &accounts.blocks {
                lines.extend(block.describe());
            }
        }
        lines.join("\n") + "\n"
    }
}

/// A `#` starts a comment at the start of a line or after a space, outside of
/// quotes, so that a command can have one.
fn without_comment(line: &str) -> &str {
    let (mut quoted, mut after_space) = (false, true);
    for (index, letter) in line.char_indices() {
        match letter {
            '"' => quoted = !quoted,
            '#' if after_space && !quoted => return &line[..index],
            _ => {}
        }
        after_space = letter.is_whitespace();
    }
    line
}

fn parse_bool(input: &str) -> Result<bool> {
    match input.trim().to_ascii_lowercase().as_str() {
        "yes" | "true" | "on" | "1" => Ok(true),
        "no" | "false" | "off" | "0" => Ok(false),
        other => bail!("expected yes/no boolean, got {other}"),
    }
}

fn parse_duration(input: &str) -> Result<Duration> {
    let input = input.trim();
    if input.is_empty() {
        bail!("duration must not be empty");
    }

    let split_at = input
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(input.len());
    let (digits, suffix) = input.split_at(split_at);
    if digits.is_empty() {
        bail!("duration must start with digits");
    }

    let value = digits.parse::<u64>()?;
    let duration = match suffix.to_ascii_lowercase().as_str() {
        "" | "s" => Duration::from_secs(value),
        "ms" => Duration::from_millis(value),
        "m" => Duration::from_secs(value.saturating_mul(60)),
        "h" => Duration::from_secs(value.saturating_mul(60 * 60)),
        other => bail!("unsupported duration suffix: {other}"),
    };

    Ok(duration)
}

fn parse_byte_size(input: &str) -> Result<usize> {
    let input = input.trim();
    if input.is_empty() {
        bail!("byte size must not be empty");
    }

    let split_at = input
        .find(|ch: char| !ch.is_ascii_digit())
        .unwrap_or(input.len());
    let (digits, suffix) = input.split_at(split_at);
    if digits.is_empty() {
        bail!("byte size must start with digits");
    }

    let value = digits.parse::<usize>()?;
    let multiplier = match suffix.to_ascii_lowercase().as_str() {
        "" | "b" => 1,
        "k" | "kb" => 1_000,
        "ki" | "kib" => 1_024,
        "m" | "mb" => 1_000_000,
        "mi" | "mib" => 1_048_576,
        other => bail!("unsupported byte size suffix: {other}"),
    };

    value
        .checked_mul(multiplier)
        .context("byte size is too large")
}

fn default_config_path() -> Result<Option<PathBuf>> {
    let home = dirs::home_dir().context("unable to determine home directory")?;
    let config_root = dirs::config_dir().unwrap_or_else(|| home.join(".config"));
    Ok(Some(config_root.join("narrowd/narrowd.conf")))
}

fn resolve_config_path(input: &str, base_dir: &Path) -> Result<PathBuf> {
    let path = expand_home(PathBuf::from(input))?;
    if path.is_absolute() {
        Ok(path)
    } else {
        Ok(base_dir.join(path))
    }
}

fn resolve_shell_command_or_path(input: &str, base_dir: &Path) -> Result<PathBuf> {
    let path = expand_home(PathBuf::from(input))?;
    if path.is_absolute() {
        return Ok(path);
    }

    if path.components().nth(1).is_none() {
        return Ok(path);
    }

    Ok(base_dir.join(path))
}

fn expand_home(path: PathBuf) -> Result<PathBuf> {
    let text = path.to_string_lossy();
    if text == "~" || text.starts_with("~/") {
        let home = dirs::home_dir().context("unable to determine home directory")?;
        if text == "~" {
            Ok(home)
        } else {
            Ok(home.join(text.trim_start_matches("~/")))
        }
    } else {
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_basic_config() {
        let mut config = AppConfig::defaults().unwrap();
        config
            .apply_text(
                "Port 9922\nListenAddress 127.0.0.1\nPasswordAuthentication no\nLoginGraceTime 20s\nAuthorizedKeysMaxSize 64KiB\n",
                Path::new("/tmp"),
            )
            .unwrap();

        assert_eq!(config.port, 9922);
        assert_eq!(config.listen_address, "127.0.0.1");
        assert_eq!(config.login_grace_time, Duration::from_secs(20));
        assert_eq!(config.authorized_keys_max_size, 64 * 1024);
        assert_eq!(config.kex_start_timeout, Duration::from_secs(5));
    }

    #[test]
    fn parses_public_exposure_limits() {
        let mut config = AppConfig::defaults().unwrap();
        config
            .apply_text(
                "MaxUnauthConnectionsGlobal 10\nMaxUnauthConnectionsPerIp 2\nPerSourcePenalties authfail:3s max:30s\nAuthorizedKeysReloadInterval 3s\nKexStartTimeout 7s\nExecMode shell-command\n",
                Path::new("/tmp"),
            )
            .unwrap();

        assert_eq!(config.max_unauth_connections_global, 10);
        assert_eq!(config.max_unauth_connections_per_ip, 2);
        assert_eq!(
            config.penalties.authentication_failed,
            Duration::from_secs(3)
        );
        assert_eq!(config.penalties.max, Duration::from_secs(30));
        assert_eq!(
            config.authorized_keys_reload_interval,
            Duration::from_secs(3)
        );
        assert_eq!(config.kex_start_timeout, Duration::from_secs(7));
        assert_eq!(config.exec_mode, ExecMode::ShellCommand);
    }

    #[test]
    fn the_described_settings_are_the_settings() {
        let mut config = AppConfig::defaults().unwrap();
        let text = "HostKey /k1\nHostKey /k2\nMaxStartups 10:30:100\nMaxAuthTries 6\n\
            PerSourcePenalties authfail:1500ms crash:2m\nServerVersion server\n\
            PerSourcePenaltyExemptList 10.0.0.0/8,2001:db8::/32 192.0.2.1\n\
            PerSourceNetBlockSize 24:56\nPermitTTY no\nLoginGraceTime 1m\n\
            KnockKeysFile /keys\nKnockPort 7000\nKnockOpenTime 2m\n";
        config.apply_text(text, Path::new("/")).unwrap();
        let described = config.describe();
        for line in [
            "HostKey /k2",
            "MaxStartups 10:30:100",
            "MaxAuthTries 6",
            "PerSourcePenalties authfail:1500ms grace-exceeded:10s crash:120s max:3600s",
            "PerSourcePenaltyExemptList 10.0.0.0/8 2001:db8::/32 192.0.2.1/32",
            "PerSourceNetBlockSize 24:56",
            "ServerVersion server",
            "PermitTTY no",
            "KnockKeysFile /keys",
            "KnockPort 7000",
            "KnockOpenTime 120s",
        ] {
            assert!(described.lines().any(|found| found == line), "{line}");
        }
        for text in [
            described.as_str(),
            &(described.clone() + "PerSourcePenalties no\n"),
        ] {
            let mut again = AppConfig::defaults().unwrap();
            again.apply_text(text, Path::new("/")).unwrap();
            assert_eq!(again.describe() == described, text == described);
        }
    }

    #[test]
    fn rsa_keys_have_a_least_size() {
        let size = |text: &str| {
            let mut config = AppConfig::defaults().unwrap();
            config
                .apply_text(text, Path::new("/"))
                .map(|()| config.required_rsa_size)
        };
        assert_eq!(size("").unwrap(), 1024);
        assert_eq!(size("RequiredRSASize 3072\n").unwrap(), 3072);
        for bad in ["512", "0", "-1", "many"] {
            assert!(size(&format!("RequiredRSASize {bad}\n")).is_err(), "{bad}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn match_blocks_take_the_settings_after_them() {
        let config = |text: &str| {
            let mut config = AppConfig::defaults().unwrap();
            config.accounts = Some(crate::executor::AccountPolicy {
                rules: crate::rules::Rules::default(),
                blocks: Vec::new(),
                limits: Limits::default(),
                strict_modes: true,
                required_rsa_size: LEAST_RSA_SIZE,
                max_size: 0,
                max_entries: 0,
                shell: None,
            });
            config.apply_text(text, Path::new("/")).map(|()| config)
        };
        let text = "AllowGroups wheel # admins\nPermitRootLogin no\nPermitTTY no\n\
            Match User backup,sftp Address 10.0.0.0/8\n    PermitTTY yes\n\
            ForceCommand echo \"a # b\" c#d # e\nMatch all\nPermitOpen none\n";
        let config_read = config(text).unwrap();
        assert!(!config_read.permit_tty);
        let described = config_read.describe();
        for line in [
            "AllowGroups wheel",
            "PermitRootLogin no",
            "PermitTTY no",
            "Match User backup,sftp Address 10.0.0.0/8",
            "    PermitTTY yes",
            "    ForceCommand echo \"a # b\" c#d",
            "Match all",
            "    PermitOpen none",
        ] {
            assert!(described.lines().any(|found| found == line), "{line}");
        }
        assert_eq!(config(&described).unwrap().describe(), described);
        for bad in [
            "Match Host a",
            "Match all\nPort 22",
            "PermitRootLogin maybe",
            "AllowTcpForwarding maybe",
            "Banner none",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
        // One user's daemon has no rules for others.
        let mut own = AppConfig::defaults().unwrap();
        own.accounts = None;
        assert!(own.apply_text("Match all\n", Path::new("/")).is_err());
        assert!(own.apply_text("ForceCommand ls\n", Path::new("/")).is_err());
        assert!(own.apply_text("AllowUsers me\n", Path::new("/")).is_ok());
    }

    #[test]
    fn refuses_unclear_limits() {
        for bad in [
            "MaxStartups 0",
            "MaxStartups 10:30",
            "MaxStartups 10:0:20",
            "MaxStartups 20:30:10",
            "PerSourcePenalties authfail",
            "PerSourcePenalties noauth:1s",
            "PerSourcePenalties max:9999999h",
            "PerSourcePenaltyExemptList 10.0.0.1/8",
            "PerSourceNetBlockSize 33:64",
            "KnockPort 0",
            "KnockOpenTime 0",
            "KnockOpenTime 25h",
            "ServerVersion OpenSSH-9",
            "ServerVersion two words",
        ] {
            let mut config = AppConfig::defaults().unwrap();
            let result = config.apply_text(bad, Path::new("/"));
            assert!(result.is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_password_auth_enable() {
        let mut config = AppConfig::defaults().unwrap();
        let err = config
            .apply_text("PasswordAuthentication yes\n", Path::new("/tmp"))
            .unwrap_err();

        assert!(err.to_string().contains("unsupported"));
    }

    #[test]
    fn parses_duration_suffixes() {
        assert_eq!(
            parse_duration("1500ms").unwrap(),
            Duration::from_millis(1500)
        );
        assert_eq!(parse_duration("15s").unwrap(), Duration::from_secs(15));
        assert_eq!(parse_duration("2m").unwrap(), Duration::from_secs(120));
        assert_eq!(parse_duration("1h").unwrap(), Duration::from_secs(3600));
    }

    #[test]
    fn parses_byte_sizes() {
        assert_eq!(parse_byte_size("256").unwrap(), 256);
        assert_eq!(parse_byte_size("64KiB").unwrap(), 64 * 1024);
        assert_eq!(parse_byte_size("1MiB").unwrap(), 1024 * 1024);
    }

    #[test]
    fn packaged_example_matches_sample_config() {
        let packaged_example = include_str!("../narrowd.conf.example");
        assert_eq!(packaged_example.replace("\r\n", "\n"), SAMPLE_CONFIG);
    }

    #[test]
    fn shell_directive_keeps_bare_command_name() {
        let mut config = AppConfig::defaults().unwrap();
        config
            .apply_text("Shell powershell.exe\n", Path::new("/tmp"))
            .unwrap();

        assert_eq!(config.shell, PathBuf::from("powershell.exe"));
    }

    #[test]
    fn shell_directive_resolves_relative_path_from_config_dir() {
        let mut config = AppConfig::defaults().unwrap();
        config
            .apply_text("Shell bin/custom-shell.exe\n", Path::new("/tmp"))
            .unwrap();

        assert_eq!(config.shell, Path::new("/tmp").join("bin/custom-shell.exe"));
    }

    #[test]
    fn rejects_incompatible_exec_mode_shell_combo() {
        let mut config = AppConfig::defaults().unwrap();
        config
            .apply_text(
                "Shell /bin/bash\nExecMode powershell\nPermitExec yes\n",
                Path::new("/tmp"),
            )
            .unwrap();

        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("ExecMode powershell"));
    }
}
