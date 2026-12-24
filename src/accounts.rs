//! Which local accounts may log in, and with which keys, as OpenSSH decides it.
//!
//! This runs in the executor, which is root. The process that reads the network
//! has no access to these files.

use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use nix::fcntl::OFlag;
use nix::unistd::{Gid, Uid, User};
use russh::keys::ssh_key::AuthorizedKeys;
use serde::{Deserialize, Serialize};

pub const DEFAULT_KEYS_FILES: [&str; 2] = [".ssh/authorized_keys", ".ssh/authorized_keys2"];

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct AccountPolicy {
    /// Relative to the user's home, with OpenSSH's `%h`, `%u` and `%%`.
    pub keys_files: Vec<String>,
    /// Empty for every user.
    pub allow_users: Vec<String>,
    pub strict_modes: bool,
    pub max_size: usize,
    pub max_entries: usize,
    /// Used instead of the shell in the passwd file.
    pub shell: Option<PathBuf>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: Uid,
    pub gid: Gid,
    pub home: PathBuf,
    pub shell: PathBuf,
}

impl AccountPolicy {
    /// The account, if it may log in at all.
    pub fn account(&self, name: &str) -> Result<Account> {
        if !self.allow_users.is_empty() && !self.allow_users.iter().any(|user| user == name) {
            bail!("not in AllowUsers");
        }
        let user = User::from_name(name)
            .context("failed to read the passwd file")?
            .context("no such user")?;
        if user.name != name || !user.dir.is_absolute() {
            bail!("unusable passwd entry");
        }
        if matches!(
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
        match fs::read_to_string("/etc/shadow") {
            Ok(shadow) if expired(&shadow, name, today()) => bail!("the account has expired"),
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(err).context("failed to read /etc/shadow"),
        }
        Ok(Account {
            name: user.name,
            uid: user.uid,
            gid: user.gid,
            home: user.dir,
            shell,
        })
    }

    /// Whether the user approved the key. The reason is for the log only.
    pub fn check_key(&self, name: &str, key: &[u8]) -> Result<()> {
        let account = self.account(name)?;
        let mut problems = Vec::new();
        for pattern in &self.keys_files {
            if pattern == "none" {
                continue;
            }
            let path = keys_path(pattern, &account)?;
            match self.read_keys(&path, &account) {
                Ok(Some(text)) => {
                    if approves(&text, key, self.max_entries) {
                        return Ok(());
                    }
                }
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

/// The path of a keys file for one user.
fn keys_path(pattern: &str, account: &Account) -> Result<PathBuf> {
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
            _ => bail!("unknown % sequence in AuthorizedKeysFile {pattern}"),
        }
    }
    // An absolute path replaces the home directory.
    Ok(account.home.join(path))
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

/// A line that cannot be read, or that limits its key with options, approves
/// nothing and does not affect the others.
fn approves(text: &str, key: &[u8], max_entries: usize) -> bool {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .take(max_entries)
        .filter_map(|line| AuthorizedKeys::new(line).next()?.ok())
        .filter(|entry| entry.config_opts().is_empty())
        .any(|entry| entry.public_key().to_bytes().is_ok_and(|own| own == key))
}

fn today() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| (time.as_secs() / 86_400) as i64)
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

/// Become the user for good. Only in a process of one thread.
pub fn become_user(name: &str) -> Result<()> {
    let user = User::from_name(name)
        .context("failed to read the passwd file")?
        .context("no such user")?;
    let login = std::ffi::CString::new(name)?;
    nix::unistd::initgroups(&login, user.gid).context("failed to set the groups")?;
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
            keys_files: DEFAULT_KEYS_FILES.map(String::from).to_vec(),
            allow_users: Vec::new(),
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

    #[test]
    fn one_bad_line_does_not_disable_the_others() {
        let text = format!("# note\n\nnot a key\nssh-ed25519 AAAA\n{KEY} a\n{KEY} again\n");
        assert!(approves(&text, &blob(KEY), 16));
        assert!(!approves(&text, &blob(OTHER), 16));
    }

    #[test]
    fn a_key_with_options_is_not_approved() {
        // cloud-init writes such a line for root when it disables its login.
        let text = format!("no-pty,command=\"echo 'Please login as admin'\" {KEY}\n{OTHER}\n");
        assert!(!approves(&text, &blob(KEY), 16));
        assert!(approves(&text, &blob(OTHER), 16));
    }

    #[test]
    fn keys_paths_follow_openssh() {
        let admin = account(Path::new("/home/admin"));
        let path = |pattern| keys_path(pattern, &admin).unwrap();
        assert_eq!(path(".ssh/keys"), Path::new("/home/admin/.ssh/keys"));
        assert_eq!(path("/etc/keys/%u"), Path::new("/etc/keys/admin"));
        assert_eq!(path("%h/50%%"), Path::new("/home/admin/50%"));
        assert!(keys_path("%x", &admin).is_err());
        assert!(keys_path("keys%", &admin).is_err());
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
        assert!(policy.account("no-such-user").is_err());
        assert!(policy.account("").is_err());
        policy.allow_users = vec!["admin".to_string()];
        let refused = policy.account("root").unwrap_err();
        assert!(refused.to_string().contains("AllowUsers"));
    }
}
