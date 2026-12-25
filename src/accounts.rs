//! Which local accounts may log in, and with which keys, as OpenSSH decides it.
//!
//! This runs in the executor, which is root. The process that reads the network
//! has no access to these files.

use std::collections::{HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use nix::fcntl::OFlag;
use nix::unistd::{Gid, Group, Uid, User};
use russh::keys::signature::Verifier;
use russh::keys::ssh_encoding::{Decode, Decoder, Encode};
use russh::keys::ssh_key::public::KeyData;
use russh::keys::ssh_key::{Algorithm, Certificate, HashAlg, PublicKey, Signature};
use serde::{Deserialize, Serialize};
use tokio::io::AsyncReadExt;

use crate::rules::{self, Attempt, KeyOptions, Limits, MatchBlock, RootLogin, Rules, unless_none};

pub const DEFAULT_KEYS_FILES: [&str; 2] = [".ssh/authorized_keys", ".ssh/authorized_keys2"];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountPolicy {
    /// Outside of all `Match` blocks. Files are relative to the user's home, with
    /// OpenSSH's `%h`, `%u` and `%%`.
    pub rules: Rules,
    pub blocks: Vec<MatchBlock>,
    /// Where the rules say nothing.
    pub limits: Limits,
    pub strict_modes: bool,
    /// In bits, for a user's key and the key of an authority.
    pub required_rsa_size: u32,
    pub max_size: usize,
    pub max_entries: usize,
    /// Used instead of the shell in the passwd file.
    pub shell: Option<PathBuf>,
}

/// Sessions that are remembered so that none logs in twice.
const MAX_SESSIONS: usize = 65_536;

/// For `AuthorizedKeysCommand`. A login has less time than that by default.
const COMMAND_TIME: Duration = Duration::from_secs(10);

/// Without it no account expires. A file that cannot be read refuses the login.
#[cfg(not(test))]
const SHADOW: &str = "/etc/shadow";
/// Unit tests do not run as root, who alone can read the real one.
#[cfg(test)]
const SHADOW: &str = "/nonexistent/shadow";

/// What a client signed to log in (RFC 4252 section 7).
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LoginProof {
    pub session_id: Vec<u8>,
    /// The request up to the signature. It names the user and the key.
    pub request: Vec<u8>,
    pub signature: Vec<u8>,
}

/// What a client logs in with.
enum Credential {
    Key(PublicKey),
    Certificate(Box<Certificate>),
}

const CERTIFICATE: &str = "-cert-v01@openssh.com";

impl Credential {
    fn read(blob: &[u8]) -> Result<Self> {
        let name = String::decode(&mut Decoder::new(blob)?)?;
        Ok(if name.ends_with(CERTIFICATE) {
            Self::Certificate(Box::new(Certificate::from_bytes(blob)?))
        } else {
            Self::Key(PublicKey::from_bytes(blob)?)
        })
    }

    /// The key that the client has to have.
    fn key(&self) -> PublicKey {
        match self {
            Self::Key(key) => key.clone(),
            Self::Certificate(certificate) => PublicKey::new(certificate.public_key().clone(), ""),
        }
    }
}

/// Reject SHA-1, and key types that are not used here.
fn check_algorithm(key: &Algorithm, signature: &Algorithm) -> Result<()> {
    if *signature == (Algorithm::Rsa { hash: None }) {
        bail!("signature algorithm not allowed");
    }
    if !crate::sshd::is_user_key_algorithm_allowed(key) {
        bail!("key algorithm not allowed");
    }
    Ok(())
}

impl LoginProof {
    /// The key or certificate, as it was sent, that this user has signed a login with.
    fn verify(&self, user: &str) -> Result<Vec<u8>> {
        // The longest exchange hash is SHA-512.
        if !(20..=64).contains(&self.session_id.len()) {
            bail!("no session identifier");
        }
        let reader = &mut Decoder::new(self.request.as_slice())?;
        let kind = u8::decode(reader)?;
        let name = String::decode(reader)?;
        let service = String::decode(reader)?;
        let method = String::decode(reader)?;
        let signed = u8::decode(reader)?;
        let algorithm = String::decode(reader)?;
        let blob = Vec::<u8>::decode(reader)?;
        // 50 is SSH_MSG_USERAUTH_REQUEST.
        if !reader.is_finished()
            || (kind, signed) != (50, 1)
            || service != "ssh-connection"
            || method != "publickey"
        {
            bail!("not a login with a key");
        }
        if name != user {
            bail!("signed for another user");
        }
        let credential = Credential::read(&blob)?;
        let algorithm = match credential {
            Credential::Key(_) => Algorithm::new(&algorithm)?,
            Credential::Certificate(_) => Algorithm::new_certificate(&algorithm)?,
        };
        let key = credential.key();
        check_algorithm(&key.algorithm(), &algorithm)?;
        let mut signature = Decoder::new(self.signature.as_slice())?;
        let decoded = Signature::decode(&mut signature)?;
        if !signature.is_finished() || decoded.algorithm() != algorithm {
            bail!("the signature has another algorithm than the request");
        }
        let mut message = Vec::new();
        self.session_id.as_slice().encode(&mut message)?;
        message.extend_from_slice(&self.request);
        if Verifier::verify(&key, &message, &decoded).is_err() {
            bail!("wrong signature");
        }
        Ok(blob)
    }
}

/// The sessions that have logged in, the latest `MAX_SESSIONS` of them.
#[derive(Default)]
pub struct UsedSessions {
    known: HashSet<Vec<u8>>,
    order: VecDeque<Vec<u8>>,
}

impl UsedSessions {
    fn claim(&mut self, session_id: &[u8]) -> Result<()> {
        if !self.known.insert(session_id.to_vec()) {
            bail!("this session has logged in before");
        }
        self.order.push_back(session_id.to_vec());
        if self.order.len() > MAX_SESSIONS
            && let Some(oldest) = self.order.pop_front()
        {
            self.known.remove(&oldest);
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: Uid,
    pub gid: Gid,
    pub home: PathBuf,
    pub shell: PathBuf,
}

/// A login that is allowed.
#[derive(Debug)]
pub struct Approved {
    pub account: Account,
    pub limits: Limits,
    /// What the login sees as `/`.
    pub chroot: Option<PathBuf>,
}

/// The names of the user's groups.
fn groups_of(user: &User) -> Result<Vec<String>> {
    let name = std::ffi::CString::new(user.name.as_str())?;
    let groups = nix::unistd::getgrouplist(&name, user.gid).context("failed to read the groups")?;
    let mut names = Vec::new();
    for group in groups {
        // A group without a name cannot be meant by any rule.
        names.extend(
            Group::from_gid(group)
                .context("failed to read the group file")?
                .map(|group| group.name),
        );
    }
    Ok(names)
}

impl AccountPolicy {
    /// The account and its rules, if it may log in at all from there.
    pub fn account(&self, name: &str, peer: IpAddr) -> Result<(Account, Rules)> {
        let user = User::from_name(name)
            .context("failed to read the passwd file")?
            .context("no such user")?;
        if user.name != name || !user.dir.is_absolute() {
            bail!("unusable passwd entry");
        }
        let groups = if rules::need_groups(&self.rules, &self.blocks) {
            groups_of(&user)?
        } else {
            Vec::new()
        };
        let rules = rules::rules_for(&self.rules, &self.blocks, name, &groups, peer)?;
        rules.admits(name, &groups, peer)?;
        if user.uid.is_root() && rules.root_login == Some(RootLogin::No) {
            bail!("PermitRootLogin is no");
        }
        // An account for SFTP only often has such a shell, and never uses it.
        let only_sftp = rules
            .limits(&self.limits, KeyOptions::default())
            .only_sftp();
        if !only_sftp
            && matches!(
                user.shell.file_name().and_then(|shell| shell.to_str()),
                Some("nologin" | "false")
            )
        {
            bail!("the shell {} allows no login", user.shell.display());
        }
        let shell = match &self.shell {
            Some(shell) => shell.clone(),
            None if user.shell.as_os_str().is_empty() => PathBuf::from("/bin/sh"),
            None => user.shell,
        };
        let can_run = fs::metadata(&shell)
            .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0);
        if !only_sftp && !can_run {
            bail!("the shell {} cannot be run", shell.display());
        }
        if !user.uid.is_root() && Path::new("/etc/nologin").exists() {
            bail!("/etc/nologin exists");
        }
        match fs::read_to_string(SHADOW) {
            Ok(shadow) if expired(&shadow, name, today()) => bail!("the account has expired"),
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err).context(format!("failed to read {SHADOW}")),
        }
        let account = Account {
            name: user.name,
            uid: user.uid,
            gid: user.gid,
            home: user.dir,
            shell,
        };
        Ok((account, rules))
    }

    /// The account that a client has proved to be allowed to use. The process that
    /// asks reads the network, so nothing it says is taken on trust, and one
    /// signature opens one login.
    pub async fn check_login(
        &self,
        name: &str,
        peer: IpAddr,
        proof: &LoginProof,
        used: &Mutex<UsedSessions>,
    ) -> Result<Approved> {
        let credential = proof.verify(name)?;
        let approved = self.check_key(name, peer, &credential).await?;
        used.lock().unwrap().claim(&proof.session_id)?;
        Ok(approved)
    }

    /// Whether the user approved the key, and for what. The reason is for the log
    /// only.
    pub async fn check_key(&self, name: &str, peer: IpAddr, blob: &[u8]) -> Result<Approved> {
        let (account, rules) = self.account(name, peer)?;
        let credential = Credential::read(blob)?;
        let is_short = |key: &KeyData| crate::sshd::is_short_rsa_key(key, self.required_rsa_size);
        if is_short(credential.key().key_data())
            || matches!(&credential, Credential::Certificate(certificate)
                if is_short(certificate.signature_key()))
        {
            bail!("an RSA key is shorter than RequiredRSASize");
        }
        let key = credential.key().to_bytes()?;
        self.check_revoked(&rules, &key)?;
        let attempt = Attempt {
            user: name,
            peer,
            now: now(),
            certificate: None,
        };
        let options = match &credential {
            Credential::Key(_) => self.find_key(&account, &rules, attempt, &key, blob).await?,
            Credential::Certificate(certificate) => {
                self.find_authority(&account, &rules, attempt, certificate, blob)
                    .await?
            }
        };
        let limits = rules.limits(&self.limits, options);
        if account.uid.is_root()
            && rules.root_login == Some(RootLogin::ForcedCommandsOnly)
            && limits.command.is_none()
        {
            bail!("PermitRootLogin is forced-commands-only, and the key has no command");
        }
        let chroot = match rules.chroot.as_deref() {
            None | Some("none") => None,
            Some(pattern) => Some(chroot_path(pattern, &account)?),
        };
        Ok(Approved {
            account,
            limits,
            chroot,
        })
    }

    fn check_revoked(&self, rules: &Rules, key: &[u8]) -> Result<()> {
        let Some(path) = unless_none(&rules.revoked_keys) else {
            return Ok(());
        };
        // A list that cannot be read may have the key in it.
        let text = self
            .read_own(Path::new(path))
            .with_context(|| format!("RevokedKeys {path}"))?;
        for line in key_lines(&text) {
            let own = PublicKey::from_openssh(line)
                .with_context(|| format!("RevokedKeys {path} has a line that is no key"))?;
            if own.to_bytes()? == key {
                bail!("the key is in RevokedKeys");
            }
        }
        Ok(())
    }

    /// Whether somebody whom the administrator or the user trusts has signed the
    /// certificate for this login.
    async fn find_authority(
        &self,
        account: &Account,
        rules: &Rules,
        attempt: Attempt<'_>,
        certificate: &Certificate,
        blob: &[u8],
    ) -> Result<KeyOptions> {
        if !certificate.cert_type().is_user() {
            bail!("a certificate for hosts");
        }
        if !(certificate.valid_after()..certificate.valid_before()).contains(&attempt.now) {
            bail!("the certificate is not valid now");
        }
        let names = certificate.valid_principals();
        if names.is_empty() {
            bail!("a certificate for everybody");
        }
        let authority = PublicKey::new(certificate.signature_key().clone(), "");
        check_algorithm(&authority.algorithm(), &certificate.signature().algorithm())?;
        certificate
            .verify_signature()
            .context("the certificate has a wrong signature")?;
        let authority = authority.to_bytes()?;
        self.check_revoked(rules, &authority)?;
        let own = KeyOptions::of_certificate(
            certificate.critical_options(),
            certificate.extensions(),
            attempt.peer,
        )?;
        if let Some(path) = unless_none(&rules.user_authorities) {
            let text = self
                .read_own(Path::new(path))
                .with_context(|| format!("TrustedUserCAKeys {path}"))?;
            let trusted = key_lines(&text)
                .filter_map(|line| PublicKey::from_openssh(line).ok()?.to_bytes().ok())
                .any(|key| key == authority);
            if trusted {
                match unless_none(&rules.principals_file) {
                    None if names.iter().any(|name| *name == account.name) => return Ok(own),
                    None => {}
                    Some(pattern) => {
                        if let Some(options) =
                            self.find_principal(pattern, account, attempt, names)?
                        {
                            return own.and(options);
                        }
                    }
                }
            }
        }
        let attempt = Attempt {
            certificate: Some(names),
            ..attempt
        };
        let line = self
            .find_key(account, rules, attempt, &authority, blob)
            .await?;
        own.and(line)
    }

    /// The options of the first name of the certificate in a principals file.
    fn find_principal(
        &self,
        pattern: &str,
        account: &Account,
        attempt: Attempt<'_>,
        names: &[String],
    ) -> Result<Option<KeyOptions>> {
        let path = account.home.join(expand(pattern, account)?);
        let Some(text) = self
            .read_keys(&path, account)
            .with_context(|| format!("AuthorizedPrincipalsFile {}", path.display()))?
        else {
            return Ok(None);
        };
        let mut refused = None;
        for line in key_lines(&text).take(self.max_entries) {
            let (options, name) = line.rsplit_once(char::is_whitespace).unwrap_or(("", line));
            if names.iter().any(|own| own == name) {
                match attempt.other_options(options.trim_end()) {
                    Ok(options) => return Ok(Some(options)),
                    Err(err) => refused = Some(err),
                }
            }
        }
        refused.map_or(Ok(None), Err)
    }

    /// A file of the administrator.
    fn read_own(&self, path: &Path) -> Result<String> {
        only_root_changes(path)?;
        let mut text = String::new();
        File::open(path)?
            .take(self.max_size as u64 + 1)
            .read_to_string(&mut text)?;
        if text.len() > self.max_size {
            bail!("larger than {} bytes", self.max_size);
        }
        Ok(text)
    }

    /// What `AuthorizedKeysCommand` prints for this login.
    async fn ask_command(
        &self,
        line: &str,
        rules: &Rules,
        account: &Account,
        blob: &[u8],
    ) -> Result<String> {
        let name = unless_none(&rules.keys_command_user).context("no AuthorizedKeysCommandUser")?;
        let runs_as = User::from_name(name)?.with_context(|| format!("no user {name}"))?;
        let mut words = line.split_whitespace();
        let program = Path::new(words.next().context("no command")?);
        only_root_changes(program)?;
        let mut arguments = words
            .map(|word| command_argument(word, account, blob))
            .collect::<Result<Vec<_>>>()?;
        if arguments.is_empty() {
            arguments.push(account.name.clone());
        }
        // As another user the groups of this process are dropped as well.
        let mut child = tokio::process::Command::new(program)
            .args(arguments)
            .env_clear()
            .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
            .current_dir("/")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .uid(runs_as.uid.as_raw())
            .gid(runs_as.gid.as_raw())
            .kill_on_drop(true)
            .spawn()?;
        let output = child.stdout.take().context("no output")?;
        let answer = async {
            let mut text = Vec::new();
            let mut output = output.take(self.max_size as u64 + 1);
            output.read_to_end(&mut text).await?;
            if text.len() > self.max_size {
                bail!("printed more than {} bytes", self.max_size);
            }
            let status = child.wait().await?;
            if !status.success() {
                bail!("ended with {status}");
            }
            Ok(String::from_utf8_lossy(&text).into_owned())
        };
        tokio::time::timeout(COMMAND_TIME, answer)
            .await
            .context("took too long")?
    }

    /// The options of the key in what the command prints and in the user's files.
    /// `offered` is what the client logs in with: the key itself, or the certificate
    /// that the key has signed.
    async fn find_key(
        &self,
        account: &Account,
        rules: &Rules,
        attempt: Attempt<'_>,
        key: &[u8],
        offered: &[u8],
    ) -> Result<KeyOptions> {
        let defaults = DEFAULT_KEYS_FILES.map(String::from);
        let mut problems = Vec::new();
        if let Some(line) = unless_none(&rules.keys_command) {
            let found = self
                .ask_command(line, rules, account, offered)
                .await
                .and_then(|text| approval(&text, key, self.max_entries, attempt));
            match found {
                Ok(Some(options)) => return Ok(options),
                Ok(None) => {}
                Err(err) => problems.push(format!("AuthorizedKeysCommand: {err:#}")),
            }
        }
        for pattern in rules.keys_files.as_deref().unwrap_or(&defaults) {
            if pattern == "none" {
                continue;
            }
            let path = account.home.join(expand(pattern, account)?);
            match self.read_keys(&path, account) {
                Ok(Some(text)) => match approval(&text, key, self.max_entries, attempt) {
                    Ok(Some(options)) => return Ok(options),
                    Ok(None) => {}
                    Err(err) => problems.push(format!("{}: {err:#}", path.display())),
                },
                Ok(None) => {}
                Err(err) => problems.push(format!("{}: {err:#}", path.display())),
            }
        }
        if problems.is_empty() {
            bail!("the user did not approve this key");
        }
        bail!("no usable approval; {}", problems.join("; "))
    }

    fn read_keys(&self, path: &Path, account: &Account) -> Result<Option<String>> {
        // This is root, and a user can put a link to any device there. Opening some
        // of them has an effect, so look at the file before it is really opened.
        let found = match OpenOptions::new()
            .read(true)
            .custom_flags(OFlag::O_PATH.bits())
            .open(path)
        {
            Ok(file) => file,
            Err(err) if matches!(err.kind(), ErrorKind::NotFound | ErrorKind::NotADirectory) => {
                return Ok(None);
            }
            Err(err) => return Err(err.into()),
        };
        if !found.metadata()?.is_file() {
            bail!("not a regular file");
        }
        let mut file = File::open(format!("/proc/self/fd/{}", found.as_raw_fd()))
            .context("cannot open the file that was checked")?;
        if self.strict_modes {
            check_modes(&file, path, account)?;
        }
        let mut text = Vec::new();
        file.by_ref()
            .take(self.max_size as u64 + 1)
            .read_to_end(&mut text)?;
        if text.len() > self.max_size {
            bail!("larger than {} bytes", self.max_size);
        }
        Ok(Some(String::from_utf8_lossy(&text).into_owned()))
    }
}

/// A path in the settings for one user. A relative keys file is in the home, and an
/// absolute one stays what it is when it is joined to that.
fn expand(pattern: &str, account: &Account) -> Result<PathBuf> {
    let home = account.home.to_str().context("unusable home directory")?;
    let mut path = String::new();
    let mut rest = pattern.chars();
    while let Some(letter) = rest.next() {
        if letter != '%' {
            path.push(letter);
            continue;
        }
        match rest.next() {
            Some('%') => path.push('%'),
            Some('h') => path.push_str(home),
            Some('u') => path.push_str(&account.name),
            _ => bail!("unknown % sequence in {pattern}"),
        }
    }
    Ok(path.into())
}

/// The directory that becomes `/` for a login. As in OpenSSH only root may be able
/// to change it, or any directory above it: who can could put files of their own
/// where programs of root look for theirs.
fn chroot_path(pattern: &str, account: &Account) -> Result<PathBuf> {
    let path = expand(pattern, account)?;
    let path = fs::canonicalize(&path)
        .with_context(|| format!("no ChrootDirectory {}", path.display()))?;
    if !path.is_dir() {
        bail!("ChrootDirectory {} is not a directory", path.display());
    }
    only_root_changes(&path)?;
    Ok(path)
}

/// Whether that is so for the file and every directory above it.
pub(crate) fn only_root_changes(path: &Path) -> Result<()> {
    for part in fs::canonicalize(path)?.ancestors() {
        let found = fs::metadata(part)?;
        if found.uid() != 0 || found.mode() & 0o022 != 0 {
            bail!("others than root can change {}", part.display());
        }
    }
    Ok(())
}

/// The `%` sequences of `AuthorizedKeysCommand`.
fn command_argument(word: &str, account: &Account, blob: &[u8]) -> Result<String> {
    let mut argument = String::new();
    let mut rest = word.chars();
    while let Some(letter) = rest.next() {
        if letter != '%' {
            argument.push(letter);
            continue;
        }
        let key = || Credential::read(blob).map(|credential| credential.key());
        // The key as in a keys file: its type and its data.
        let text = |place: usize| -> Result<String> {
            let line = match Credential::read(blob)? {
                Credential::Key(key) => key.to_openssh()?,
                Credential::Certificate(certificate) => certificate.to_openssh()?,
            };
            let word = line.split_whitespace().nth(place);
            Ok(word.context("unusable key")?.to_string())
        };
        match rest.next() {
            Some('%') => argument.push('%'),
            Some('u') => argument.push_str(&account.name),
            Some('U') => argument.push_str(&account.uid.to_string()),
            Some('h') => argument.push_str(account.home.to_str().context("unusable home")?),
            Some('t') => argument.push_str(&text(0)?),
            Some('k') => argument.push_str(&text(1)?),
            Some('f') => argument.push_str(&key()?.fingerprint(HashAlg::Sha256).to_string()),
            _ => bail!("unknown % sequence in {word}"),
        }
    }
    Ok(argument)
}

/// The lines that are neither empty nor a comment.
fn key_lines(text: &str) -> impl Iterator<Item = &str> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
}

/// OpenSSH's StrictModes: nobody but root and the user may be able to change the
/// file, or a directory from it up to the user's home.
fn check_modes(file: &File, path: &Path, account: &Account) -> Result<()> {
    let safe = |found: &fs::Metadata| {
        (found.uid() == 0 || found.uid() == account.uid.as_raw()) && found.mode() & 0o022 == 0
    };
    if !safe(&file.metadata()?) {
        bail!("bad owner or modes");
    }
    let real = fs::canonicalize(path)?;
    let home = fs::canonicalize(&account.home).ok();
    for directory in real.ancestors().skip(1) {
        if !safe(&fs::metadata(directory)?) {
            bail!("bad owner or modes of {}", directory.display());
        }
        if home.as_deref() == Some(directory) {
            break;
        }
    }
    Ok(())
}

/// The options of the first line that approves the key. A line that cannot be read,
/// or that is not for this client, approves nothing and does not affect the others.
fn approval(
    text: &str,
    key: &[u8],
    max_entries: usize,
    attempt: Attempt<'_>,
) -> Result<Option<KeyOptions>> {
    let is_key = |text: &str| PublicKey::from_openssh(text).is_ok();
    let mut refused = None;
    for (options, own) in key_lines(text)
        .take(max_entries)
        .filter_map(|line| rules::split_key_line(line, is_key))
    {
        let own = PublicKey::from_openssh(&own)?;
        if own.to_bytes().is_ok_and(|own| own == key) {
            match attempt.key_options(options) {
                Ok(options) => return Ok(Some(options)),
                Err(err) => refused = Some(err),
            }
        }
    }
    refused.map_or(Ok(None), Err)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

fn today() -> i64 {
    (now() / 86_400) as i64
}

/// A locked password does not matter: it is what an account with keys only has.
fn expired(shadow: &str, name: &str, today: i64) -> bool {
    shadow
        .lines()
        .map(|line| line.split(':').collect::<Vec<_>>())
        .find(|fields| fields.first() == Some(&name))
        .and_then(|fields| fields.get(7)?.parse::<i64>().ok())
        .is_some_and(|last| last >= 0 && today > last)
}

/// Become the user for good, with this directory as `/` if there is one. Only in a
/// process of one thread.
pub fn become_user(name: &str, chroot: Option<&Path>) -> Result<()> {
    let user = User::from_name(name)
        .context("failed to read the passwd file")?
        .context("no such user")?;
    let login = std::ffi::CString::new(name)?;
    nix::unistd::initgroups(&login, user.gid).context("failed to set the groups")?;
    // The files with the users and groups may not exist in there.
    if let Some(chroot) = chroot {
        nix::unistd::chroot(chroot)
            .with_context(|| format!("failed to change / to {}", chroot.display()))?;
        nix::unistd::chdir("/").context("failed to enter the new /")?;
    }
    nix::unistd::setresgid(user.gid, user.gid, user.gid).context("failed to set the group")?;
    nix::unistd::setresuid(user.uid, user.uid, user.uid).context("failed to set the user")?;
    if !user.uid.is_root() && nix::unistd::setuid(Uid::from_raw(0)).is_ok() {
        bail!("root could be regained");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    const PEER: IpAddr = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
    const ATTEMPT: Attempt = Attempt {
        user: "admin",
        peer: PEER,
        now: 0,
        certificate: None,
    };
    const KEY: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILM+rvN+ot98qgEN796jTiQfZfG1KaT0PtFDJ/XFSqti";
    const OTHER: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIKkBZe9F+Q52g8f+k38RXvJY8A8+P9MNm+8cTxS55U8W";

    fn blob(line: &str) -> Vec<u8> {
        russh::keys::ssh_key::PublicKey::from_openssh(line)
            .unwrap()
            .to_bytes()
            .unwrap()
    }

    fn policy() -> AccountPolicy {
        AccountPolicy {
            rules: Rules::default(),
            blocks: Vec::new(),
            limits: Limits::default(),
            strict_modes: true,
            required_rsa_size: 1024,
            max_size: 4096,
            max_entries: 16,
            shell: None,
        }
    }

    fn account(home: &Path) -> Account {
        Account {
            name: "admin".to_string(),
            uid: nix::unistd::getuid(),
            gid: nix::unistd::getgid(),
            home: home.to_path_buf(),
            shell: "/bin/sh".into(),
        }
    }

    fn mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// A login as a client signs it.
    fn proof(key: &russh::keys::PrivateKey, session_id: &[u8], user: &str) -> LoginProof {
        use russh::keys::signature::Signer;
        let mut request = vec![50];
        for text in [user, "ssh-connection", "publickey"] {
            text.encode(&mut request).unwrap();
        }
        request.push(1);
        key.algorithm().as_str().encode(&mut request).unwrap();
        let blob = key.public_key().to_bytes().unwrap();
        blob.as_slice().encode(&mut request).unwrap();
        let mut message = Vec::new();
        session_id.encode(&mut message).unwrap();
        message.extend_from_slice(&request);
        let signed: Signature = key.try_sign(&message).unwrap();
        let mut signature = Vec::new();
        signed.encode(&mut signature).unwrap();
        LoginProof {
            session_id: session_id.to_vec(),
            request,
            signature,
        }
    }

    fn new_key(algorithm: Algorithm) -> russh::keys::PrivateKey {
        let mut random = getrandom::rand_core::UnwrapErr(getrandom::SysRng);
        russh::keys::PrivateKey::random(&mut random, algorithm).unwrap()
    }

    #[test]
    fn a_login_needs_the_signature_of_this_user_and_session() {
        let curve = russh::keys::EcdsaCurve::NistP256;
        for algorithm in [Algorithm::Ed25519, Algorithm::Ecdsa { curve }] {
            let key = new_key(algorithm.clone());
            let good = proof(&key, &[7; 32], "admin");
            let signer = good.verify("admin").unwrap();
            assert_eq!(signer, key.public_key().to_bytes().unwrap());
            assert!(good.verify("root").is_err());

            // The network process can change anything, but cannot sign.
            let mut renamed = good.clone();
            renamed.request = proof(&key, &[7; 32], "root").request;
            assert!(renamed.verify("root").is_err());
            let mut moved = good.clone();
            moved.session_id = vec![8; 32];
            assert!(moved.verify("admin").is_err());
            let mut other_key = good.clone();
            other_key.request = proof(&new_key(algorithm), &[7; 32], "admin").request;
            assert!(other_key.verify("admin").is_err());
            for part in 0..3 {
                let mut changed = good.clone();
                let bytes = match part {
                    0 => &mut changed.session_id,
                    1 => &mut changed.request,
                    _ => &mut changed.signature,
                };
                let last = bytes.len() - 1;
                bytes[last] ^= 1;
                assert!(changed.verify("admin").is_err(), "{part}");
                bytes_cut(&mut changed, part);
                assert!(changed.verify("admin").is_err(), "{part}");
            }
        }
    }

    fn bytes_cut(proof: &mut LoginProof, part: usize) {
        match part {
            0 => proof.session_id.clear(),
            1 => proof.request.truncate(20),
            _ => proof.signature.truncate(8),
        }
    }

    #[test]
    fn a_request_without_a_signature_is_no_login() {
        let key = new_key(Algorithm::Ed25519);
        let mut probe = proof(&key, &[7; 32], "admin");
        // The flag that says a signature follows.
        let flag = 1 + 4 + "admin".len() + 4 + "ssh-connection".len() + 4 + "publickey".len();
        assert_eq!(probe.request[flag], 1);
        probe.request[flag] = 0;
        let refused = probe.verify("admin").unwrap_err();
        assert!(refused.to_string().contains("not a login"));
    }

    #[tokio::test]
    async fn a_signature_opens_one_login() {
        // The user who runs the test, with a home and a shell that exist.
        let user = User::from_uid(nix::unistd::getuid()).unwrap().unwrap();
        let root = TempDir::new().unwrap();
        let keys = root.path().join("keys");
        let key = new_key(Algorithm::Ed25519);
        fs::write(&keys, key.public_key().to_openssh().unwrap()).unwrap();
        let mut policy = policy();
        policy.rules.keys_files = Some(vec![keys.to_str().unwrap().to_string()]);
        policy.strict_modes = false;
        policy.shell = Some("/bin/sh".into());
        let used = Mutex::new(UsedSessions::default());
        let login = async |key: &russh::keys::PrivateKey, session: u8| {
            let proof = proof(key, &[session; 32], &user.name);
            policy.check_login(&user.name, PEER, &proof, &used).await
        };
        assert_eq!(login(&key, 1).await.unwrap().account.uid, user.uid);
        let again = login(&key, 1).await.unwrap_err();
        assert!(again.to_string().contains("before"), "{again:#}");
        assert!(login(&key, 2).await.is_ok());
        // A stranger's own signature is good, and nobody approved the key.
        assert!(login(&new_key(Algorithm::Ed25519), 3).await.is_err());
        assert!(login(&key, 3).await.is_ok());
    }

    #[test]
    fn used_sessions_are_bounded() {
        let mut used = UsedSessions::default();
        for index in 0..=MAX_SESSIONS as u32 {
            used.claim(&index.to_be_bytes()).unwrap();
        }
        assert_eq!(used.known.len(), MAX_SESSIONS);
        assert_eq!(used.order.len(), MAX_SESSIONS);
        assert!(used.claim(&1_u32.to_be_bytes()).is_err());
        assert!(used.claim(&0_u32.to_be_bytes()).is_ok());
    }

    #[test]
    fn one_bad_line_does_not_disable_the_others() {
        let text = format!("# note\n\nnot a key\nssh-ed25519 AAAA\n{KEY} a\n{KEY} again\n");
        let find = |key| approval(&text, &blob(key), 16, ATTEMPT).unwrap();
        assert!(find(KEY).is_some());
        assert!(find(OTHER).is_none());
    }

    #[test]
    fn a_key_with_options_is_approved_for_what_they_allow() {
        // cloud-init writes such a line for root when it disables its login.
        let text = format!("no-pty,command=\"echo 'Please login as admin'\" {KEY}\n{OTHER}\n");
        let find = |text: &str, key| approval(text, &blob(key), 16, ATTEMPT);
        let options = find(&text, KEY).unwrap().unwrap();
        assert_eq!(
            options.command.as_deref(),
            Some("echo 'Please login as admin'")
        );
        assert!(find(&text, OTHER).unwrap().unwrap().command.is_none());
        for refused in [
            "from=\"10.0.0.0/8\"",
            "expiry-time=\"19700101\"",
            "new-limit",
        ] {
            let text = format!("{refused} {KEY}\n");
            assert!(find(&text, KEY).is_err(), "{refused}");
            // A later line can still approve it.
            assert!(find(&format!("{text}{KEY}"), KEY).unwrap().is_some());
        }
    }

    #[test]
    fn a_new_root_belongs_to_root() {
        let root = TempDir::new().unwrap();
        let admin = account(root.path());
        // Not every machine keeps its own root like that.
        let about = fs::metadata("/").unwrap();
        let is_safe = about.uid() == 0 && about.mode() & 0o022 == 0;
        assert_eq!(chroot_path("/", &admin).is_ok(), is_safe);
        // This one and the directory above it are open to others.
        assert!(chroot_path("%h", &admin).is_err());
        assert!(chroot_path("/nonexistent/%u", &admin).is_err());
    }

    #[test]
    fn keys_paths_follow_openssh() {
        let admin = account(Path::new("/home/admin"));
        let path = |pattern| admin.home.join(expand(pattern, &admin).unwrap());
        assert_eq!(path(".ssh/keys"), Path::new("/home/admin/.ssh/keys"));
        assert_eq!(path("/etc/keys/%u"), Path::new("/etc/keys/admin"));
        assert_eq!(path("%h/50%%"), Path::new("/home/admin/50%"));
        assert!(expand("%x", &admin).is_err());
        assert!(expand("keys%", &admin).is_err());
    }

    #[test]
    fn files_that_others_can_change_are_refused() {
        let root = TempDir::new().unwrap();
        let (home, ssh) = (root.path().join("home"), root.path().join("home/.ssh"));
        let keys = ssh.join("authorized_keys");
        fs::create_dir_all(&ssh).unwrap();
        fs::write(&keys, KEY).unwrap();
        let admin = account(&home);
        for (path, good, bad) in [
            (&keys, 0o600, 0o620),
            (&ssh, 0o700, 0o770),
            (&home, 0o755, 0o777),
        ] {
            for path in [&keys, &ssh, &home] {
                mode(path, 0o700);
            }
            mode(path, good);
            assert!(policy().read_keys(&keys, &admin).unwrap().is_some());
            mode(path, bad);
            assert!(policy().read_keys(&keys, &admin).is_err(), "{path:?}");
            let mut loose = policy();
            loose.strict_modes = false;
            assert!(loose.read_keys(&keys, &admin).unwrap().is_some());
        }
    }

    #[test]
    fn odd_keys_files_are_refused_and_missing_ones_skipped() {
        let root = TempDir::new().unwrap();
        mode(root.path(), 0o700);
        let admin = account(root.path());
        let path = root.path().join("keys");
        assert!(policy().read_keys(&path, &admin).unwrap().is_none());
        assert!(
            policy()
                .read_keys(&path.join("x"), &admin)
                .unwrap()
                .is_none()
        );
        nix::unistd::mkfifo(&path, nix::sys::stat::Mode::S_IRUSR).unwrap();
        assert!(policy().read_keys(&path, &admin).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("/dev/null", &path).unwrap();
        let refused = policy().read_keys(&path, &admin).unwrap_err();
        assert!(refused.to_string().contains("not a regular file"));
        fs::remove_file(&path).unwrap();
        fs::write(&path, "x".repeat(5000)).unwrap();
        mode(&path, 0o600);
        assert!(policy().read_keys(&path, &admin).is_err());
    }

    #[test]
    fn reads_the_expiry_of_the_named_account() {
        let shadow =
            "root:*:19000:0:99999:7:::\nadmin:!:19000:0:99999:7::20000:\nother:!::::::1:\n";
        assert!(!expired(shadow, "root", 30_000));
        assert!(!expired(shadow, "admin", 20_000));
        assert!(expired(shadow, "admin", 20_001));
        assert!(!expired(shadow, "nobody", 30_000));
    }

    #[test]
    fn only_listed_and_known_users_have_an_account() {
        let mut policy = policy();
        assert!(policy.account("no-such-user", PEER).is_err());
        assert!(policy.account("", PEER).is_err());
        policy.rules.allow_users = Some(vec!["admin".to_string()]);
        let refused = policy.account("root", PEER).unwrap_err();
        assert!(refused.to_string().contains("AllowUsers"));
    }

    #[test]
    fn root_can_be_kept_out() {
        let mut policy = policy();
        policy.shell = Some("/bin/sh".into());
        for (value, allowed) in [
            (RootLogin::Yes, true),
            (RootLogin::ForcedCommandsOnly, true),
            (RootLogin::No, false),
        ] {
            policy.rules.root_login = Some(value);
            assert_eq!(policy.account("root", PEER).is_ok(), allowed, "{value:?}");
        }
    }

    fn certificate(
        authority: &russh::keys::PrivateKey,
        key: &russh::keys::PrivateKey,
        names: &[&str],
        kind: russh::keys::ssh_key::certificate::CertType,
        times: (u64, u64),
    ) -> Certificate {
        let mut builder = russh::keys::ssh_key::certificate::Builder::new(
            vec![7; 32],
            key.public_key().key_data().clone(),
            times.0,
            times.1,
        )
        .unwrap();
        builder.cert_type(kind).unwrap();
        if names.is_empty() {
            builder.all_principals_valid().unwrap();
        }
        for name in names {
            builder.valid_principal(*name).unwrap();
        }
        builder.extension("permit-pty", "").unwrap();
        builder.sign(authority).unwrap()
    }

    #[tokio::test]
    async fn a_certificate_needs_an_authority_that_the_user_trusts() {
        use russh::keys::ssh_key::certificate::CertType;
        let user = User::from_uid(nix::unistd::getuid()).unwrap().unwrap();
        let root = TempDir::new().unwrap();
        let keys = root.path().join("keys");
        let authority = new_key(Algorithm::Ed25519);
        let key = new_key(Algorithm::Ed25519);
        let line = authority.public_key().to_openssh().unwrap();
        let mut policy = policy();
        policy.rules.keys_files = Some(vec![keys.to_str().unwrap().to_string()]);
        policy.strict_modes = false;
        policy.shell = Some("/bin/sh".into());
        let always = (0, now() + 3600);
        let check = async |certificate: Certificate| {
            let blob = certificate.to_bytes().unwrap();
            policy.check_key(&user.name, PEER, &blob).await
        };
        let name = user.name.as_str();
        let good = || certificate(&authority, &key, &["x", name], CertType::User, always);

        // The authority's key alone is for itself.
        fs::write(&keys, &line).unwrap();
        assert!(check(good()).await.is_err());
        fs::write(&keys, format!("cert-authority {line}")).unwrap();
        let limits = check(good()).await.unwrap().limits;
        assert!(limits.tty && !limits.local_forwarding);
        let bare = authority.public_key().to_bytes().unwrap();
        assert!(policy.check_key(name, PEER, &bare).await.is_err());

        let other = new_key(Algorithm::Ed25519);
        for (what, bad) in [
            (
                "authority",
                certificate(&other, &key, &[name], CertType::User, always),
            ),
            (
                "name",
                certificate(&authority, &key, &["x"], CertType::User, always),
            ),
            (
                "no name",
                certificate(&authority, &key, &[], CertType::User, always),
            ),
            (
                "kind",
                certificate(&authority, &key, &[name], CertType::Host, always),
            ),
            (
                "past",
                certificate(&authority, &key, &[name], CertType::User, (0, 1000)),
            ),
            (
                "future",
                certificate(
                    &authority,
                    &key,
                    &[name],
                    CertType::User,
                    (always.1, always.1 + 1),
                ),
            ),
        ] {
            assert!(check(bad).await.is_err(), "{what}");
        }
        let mut blob = good().to_bytes().unwrap();
        // In the signature, which is the end.
        *blob.last_mut().unwrap() ^= 1;
        assert!(policy.check_key(name, PEER, &blob).await.is_err());
        fs::write(&keys, format!("cert-authority,principals=\"x\" {line}")).unwrap();
        assert!(check(good()).await.is_ok());
    }

    #[test]
    fn arguments_of_the_keys_command() {
        let admin = account(Path::new("/home/admin"));
        let argument = |word| command_argument(word, &admin, &blob(KEY));
        assert_eq!(argument("a%%%u:%h").unwrap(), "a%admin:/home/admin");
        let line = format!("{} {}", argument("%t").unwrap(), argument("%k").unwrap());
        assert_eq!(line, KEY);
        assert!(argument("%f").unwrap().starts_with("SHA256:"));
        assert!(argument("%x").is_err() && argument("%").is_err());
    }
}
