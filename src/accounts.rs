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
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use nix::fcntl::OFlag;
use nix::unistd::{Gid, Group, Uid, User};
use russh::keys::signature::Verifier;
use russh::keys::ssh_encoding::{Decode, Encode, Reader};
use russh::keys::ssh_key::{Algorithm, PublicKey, Signature};
use serde::{Deserialize, Serialize};

use crate::rules::{self, KeyOptions, Limits, MatchBlock, RootLogin, Rules};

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
    pub max_size: usize,
    pub max_entries: usize,
    /// Used instead of the shell in the passwd file.
    pub shell: Option<PathBuf>,
}

/// Sessions that are remembered so that none logs in twice.
const MAX_SESSIONS: usize = 65_536;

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

impl LoginProof {
    /// The key that signed this login of this user.
    fn verify(&self, user: &str) -> Result<PublicKey> {
        // The longest exchange hash is SHA-512.
        if !(20..=64).contains(&self.session_id.len()) {
            bail!("no session identifier");
        }
        let mut request = self.request.as_slice();
        let reader = &mut request;
        let kind = u8::decode(reader)?;
        let name = String::decode(reader)?;
        let service = String::decode(reader)?;
        let method = String::decode(reader)?;
        let signed = u8::decode(reader)?;
        let algorithm = String::decode(reader)?;
        let key = Vec::<u8>::decode(reader)?;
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
        let algorithm = Algorithm::new(&algorithm)?;
        // SHA-1.
        if algorithm == (Algorithm::Rsa { hash: None }) {
            bail!("signature algorithm not allowed");
        }
        let mut signature = self.signature.as_slice();
        let decoded = Signature::decode(&mut signature)?;
        if !signature.is_empty() || decoded.algorithm() != algorithm {
            bail!("the signature has another algorithm than the request");
        }
        let key = PublicKey::from_bytes(&key)?;
        if !crate::sshd::is_user_key_algorithm_allowed(&key.algorithm()) {
            bail!("key algorithm not allowed");
        }
        let mut message = Vec::new();
        self.session_id.as_slice().encode(&mut message)?;
        message.extend_from_slice(&self.request);
        if Verifier::verify(&key, &message, &decoded).is_err() {
            bail!("wrong signature");
        }
        Ok(key)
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
    let groups =
        nix::unistd::getgrouplist(&name, user.gid).context("failed to read the groups")?;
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
        if !only_sftp && matches!(
            user.shell.file_name().and_then(|shell| shell.to_str()),
            Some("nologin" | "false")
        ) {
            bail!("the shell {} allows no login", user.shell.display());
        }
        let shell = match &self.shell {
            Some(shell) => shell.clone(),
            None if user.shell.as_os_str().is_empty() => PathBuf::from("/bin/sh"),
            None => user.shell,
        };
        if !fs::metadata(&shell)
            .is_ok_and(|file| file.is_file() && file.permissions().mode() & 0o111 != 0)
        {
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
    pub fn check_login(
        &self,
        name: &str,
        peer: IpAddr,
        proof: &LoginProof,
        used: &mut UsedSessions,
    ) -> Result<Approved> {
        let key = proof.verify(name)?;
        let approved = self.check_key(name, peer, &key.to_bytes()?)?;
        used.claim(&proof.session_id)?;
        Ok(approved)
    }

    /// Whether the user approved the key, and for what. The reason is for the log
    /// only.
    pub fn check_key(&self, name: &str, peer: IpAddr, key: &[u8]) -> Result<Approved> {
        let (account, rules) = self.account(name, peer)?;
        let options = self.find_key(&account, &rules, peer, key)?;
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

    fn find_key(
        &self,
        account: &Account,
        rules: &Rules,
        peer: IpAddr,
        key: &[u8],
    ) -> Result<KeyOptions> {
        let defaults = DEFAULT_KEYS_FILES.map(String::from);
        let mut problems = Vec::new();
        for pattern in rules.keys_files.as_deref().unwrap_or(&defaults) {
            if pattern == "none" {
                continue;
            }
            let path = account.home.join(expand(pattern, account)?);
            match self.read_keys(&path, account) {
                Ok(Some(text)) => match approval(&text, key, self.max_entries, peer, now()) {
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
    for directory in path.ancestors() {
        let found = fs::metadata(directory)?;
        if !found.is_dir() || found.uid() != 0 || found.mode() & 0o022 != 0 {
            bail!(
                "ChrootDirectory {}: {} is not a directory that only root can change",
                path.display(),
                directory.display()
            );
        }
    }
    Ok(path)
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
    peer: IpAddr,
    now: u64,
) -> Result<Option<KeyOptions>> {
    let is_key = |text: &str| PublicKey::from_openssh(text).is_ok();
    let mut refused = None;
    for (options, own) in text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(max_entries)
        .filter_map(|line| rules::split_key_line(line, is_key))
    {
        let own = PublicKey::from_openssh(&own)?;
        if own.to_bytes().is_ok_and(|own| own == key) {
            match rules::key_options(options, peer, now) {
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
            assert_eq!(signer.key_data(), key.public_key().key_data());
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

    #[test]
    fn a_signature_opens_one_login() {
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
        let mut used = UsedSessions::default();
        let mut login = |key: &russh::keys::PrivateKey, session: u8| {
            policy.check_login(
                &user.name,
                PEER,
                &proof(key, &[session; 32], &user.name),
                &mut used,
            )
        };
        assert_eq!(login(&key, 1).unwrap().account.uid, user.uid);
        let again = login(&key, 1).unwrap_err();
        assert!(again.to_string().contains("before"), "{again:#}");
        assert!(login(&key, 2).is_ok());
        // A stranger's own signature is good, and nobody approved the key.
        assert!(login(&new_key(Algorithm::Ed25519), 3).is_err());
        assert!(login(&key, 3).is_ok());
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
        let find = |key| approval(&text, &blob(key), 16, PEER, 0).unwrap();
        assert!(find(KEY).is_some());
        assert!(find(OTHER).is_none());
    }

    #[test]
    fn a_key_with_options_is_approved_for_what_they_allow() {
        // cloud-init writes such a line for root when it disables its login.
        let text = format!("no-pty,command=\"echo 'Please login as admin'\" {KEY}\n{OTHER}\n");
        let find = |text: &str, key| approval(text, &blob(key), 16, PEER, 0);
        let options = find(&text, KEY).unwrap().unwrap();
        assert_eq!(
            options.command.as_deref(),
            Some("echo 'Please login as admin'")
        );
        assert!(find(&text, OTHER).unwrap().unwrap().command.is_none());
        for refused in ["from=\"10.0.0.0/8\"", "expiry-time=\"19700101\"", "new-limit"] {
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
        assert_eq!(chroot_path("/", &admin).unwrap(), Path::new("/"));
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
}
