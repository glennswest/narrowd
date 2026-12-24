//! What a login may do: the settings that `Match` can change, the options in front
//! of a key, and the limits that follow from both.
//!
//! The root helper works the limits out for each login. The login's own helper
//! keeps to them, so that the process that reads the network cannot lift them.

use std::collections::BTreeMap;
use std::net::IpAddr;

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::admission::Network;

/// As a forced command: SFTP in the helper itself, without a shell.
pub const INTERNAL_SFTP: &str = "internal-sftp";

/// What a forward may connect to or listen on. `None` is anything.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Place {
    host: Option<String>,
    port: Option<u16>,
}

impl Place {
    fn parse(text: &str, host_optional: bool) -> Result<Self> {
        let port = |text: &str| -> Result<Option<u16>> {
            if text == "*" {
                return Ok(None);
            }
            Ok(Some(
                text.parse()
                    .with_context(|| format!("invalid port {text}"))?,
            ))
        };
        let (host, number) = match text.strip_prefix('[') {
            Some(rest) => rest
                .split_once("]:")
                .with_context(|| format!("{text} is not [address]:port"))?,
            None => match text.rsplit_once(':') {
                Some((host, _)) if host.contains(':') => {
                    bail!("an IPv6 address needs brackets: {text}")
                }
                Some(parts) => parts,
                None if host_optional => ("*", text),
                None => bail!("{text} is not host:port"),
            },
        };
        if host.is_empty() {
            bail!("{text} has no host");
        }
        Ok(Self {
            host: (host != "*").then(|| host.to_string()),
            port: port(number)?,
        })
    }

    /// Hosts are compared as they are written. Nothing is looked up.
    fn covers(&self, host: &str, port: u16) -> bool {
        self.port.is_none_or(|own| own == port)
            && self
                .host
                .as_ref()
                .is_none_or(|own| own.eq_ignore_ascii_case(host))
    }

    fn describe(&self) -> String {
        let host = match &self.host {
            None => "*".to_string(),
            Some(host) if host.contains(':') => format!("[{host}]"),
            Some(host) => host.clone(),
        };
        let port = self
            .port
            .map_or_else(|| "*".to_string(), |port| port.to_string());
        format!("{host}:{port}")
    }
}

/// `any`, `none`, or a list of places.
fn places(values: &[&str], host_optional: bool) -> Result<Vec<Place>> {
    match values {
        ["any"] => Ok(vec![Place {
            host: None,
            port: None,
        }]),
        ["none"] => Ok(Vec::new()),
        _ => values
            .iter()
            .map(|value| Place::parse(value, host_optional))
            .collect(),
    }
}

/// What one login may do.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Limits {
    pub tty: bool,
    pub exec: bool,
    pub sftp: bool,
    pub local_forwarding: bool,
    pub remote_forwarding: bool,
    /// Whether processes here may use the agent of the client.
    pub agent: bool,
    pub gateway_ports: bool,
    /// Runs instead of whatever the client asks for.
    pub command: Option<String>,
    /// The lists of the settings and of the key. Each has to allow a place.
    pub(crate) open: Vec<Vec<Place>>,
    pub(crate) listen: Vec<Vec<Place>>,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            tty: true,
            exec: true,
            sftp: true,
            local_forwarding: true,
            remote_forwarding: true,
            agent: true,
            gateway_ports: false,
            command: None,
            open: Vec::new(),
            listen: Vec::new(),
        }
    }
}

impl Limits {
    /// Whether every session of the login is SFTP.
    pub fn only_sftp(&self) -> bool {
        self.command.as_deref().is_some_and(is_internal_sftp)
    }

    /// Whether the client may start a command of its own, or the forced one.
    pub fn allows_exec(&self) -> bool {
        self.exec || self.command.is_some()
    }

    pub fn check_sftp(&self) -> Result<()> {
        if !self.sftp || (self.command.is_some() && !self.only_sftp()) {
            bail!("SFTP is not allowed for this login");
        }
        Ok(())
    }

    pub fn check_open(&self, host: &str, port: u16) -> Result<()> {
        if !self.local_forwarding || !allowed(&self.open, host, port) {
            bail!("a forward to {host}:{port} is not allowed for this login");
        }
        Ok(())
    }

    /// The address to listen on for the one that the client asked for.
    pub fn listen_address<'a>(&self, address: &'a str, port: u16) -> Result<&'a str> {
        if !self.remote_forwarding || !allowed(&self.listen, address, port) {
            bail!("a forward from {address}:{port} is not allowed for this login");
        }
        // Whatever the client asked for, as OpenSSH does.
        Ok(if self.gateway_ports {
            address
        } else {
            "localhost"
        })
    }

    /// Refuse a process that is not allowed, and put the forced command in place of
    /// the one asked for.
    pub fn apply(
        &self,
        has_terminal: bool,
        command: &mut Option<String>,
        env: &mut BTreeMap<String, String>,
    ) -> Result<()> {
        if has_terminal && !self.tty {
            bail!("a terminal is not allowed for this login");
        }
        if self.only_sftp() {
            bail!("only SFTP is allowed for this login");
        }
        env.remove("SSH_ORIGINAL_COMMAND");
        if let Some(forced) = &self.command {
            if let Some(original) = command.replace(forced.clone()) {
                env.insert("SSH_ORIGINAL_COMMAND".to_string(), original);
            }
        } else if command.is_some() && !self.exec {
            bail!("a command is not allowed for this login");
        }
        Ok(())
    }
}

/// OpenSSH also takes options after the name. They do not limit anything here, so
/// they are not accepted as if they did.
fn is_internal_sftp(command: &str) -> bool {
    command == INTERNAL_SFTP
}

fn allowed(lists: &[Vec<Place>], host: &str, port: u16) -> bool {
    lists
        .iter()
        .all(|list| list.iter().any(|place| place.covers(host, port)))
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum RootLogin {
    Yes,
    ForcedCommandsOnly,
    No,
}

/// Settings that can also stand in a `Match` block. `None` is not set there.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Rules {
    pub keys_files: Option<Vec<String>>,
    pub allow_users: Option<Vec<String>>,
    pub deny_users: Option<Vec<String>>,
    pub allow_groups: Option<Vec<String>>,
    pub deny_groups: Option<Vec<String>>,
    pub root_login: Option<RootLogin>,
    pub command: Option<String>,
    pub chroot: Option<String>,
    /// Files with the keys that sign certificates, with the names that a user
    /// accepts in them, and with the keys that are good for nothing.
    pub user_authorities: Option<String>,
    pub principals_file: Option<String>,
    pub revoked_keys: Option<String>,
    /// Prints lines like those of a keys file.
    pub keys_command: Option<String>,
    pub keys_command_user: Option<String>,
    tty: Option<bool>,
    exec: Option<bool>,
    sftp: Option<bool>,
    local_forwarding: Option<bool>,
    remote_forwarding: Option<bool>,
    agent: Option<bool>,
    gateway_ports: Option<bool>,
    open: Option<Vec<Place>>,
    listen: Option<Vec<Place>>,
}

impl Rules {
    /// Take one setting. `false` if it is none of these. `rest` is the line after
    /// the name, and `values` are its words.
    pub fn set(&mut self, name: &str, rest: &str, values: &[&str]) -> Result<bool> {
        let one = || match values {
            [value] => Ok(*value),
            _ => bail!("expected one value"),
        };
        let yes = || match one()?.to_ascii_lowercase().as_str() {
            "yes" | "true" | "on" | "1" => Ok(true),
            "no" | "false" | "off" | "0" => Ok(false),
            other => bail!("expected yes or no, got {other}"),
        };
        match name.to_ascii_lowercase().as_str() {
            "authorizedkeysfile" => {
                self.keys_files = Some(values.iter().map(ToString::to_string).collect());
            }
            "allowusers" => add_names(&mut self.allow_users, values, true)?,
            "denyusers" => add_names(&mut self.deny_users, values, true)?,
            "allowgroups" => add_names(&mut self.allow_groups, values, false)?,
            "denygroups" => add_names(&mut self.deny_groups, values, false)?,
            "permitrootlogin" => {
                self.root_login = Some(match one()?.to_ascii_lowercase().as_str() {
                    // There are no passwords, so these are the same.
                    "yes" | "prohibit-password" | "without-password" => RootLogin::Yes,
                    "forced-commands-only" => RootLogin::ForcedCommandsOnly,
                    "no" => RootLogin::No,
                    other => bail!("unknown value {other}"),
                });
            }
            "forcecommand" => {
                if rest.starts_with(INTERNAL_SFTP) && rest != INTERNAL_SFTP {
                    bail!("{INTERNAL_SFTP} takes no options here");
                }
                self.command = Some(rest.to_string());
            }
            "chrootdirectory" => {
                if rest != "none" && !rest.starts_with(['/', '%']) {
                    bail!("expected an absolute path or none");
                }
                self.chroot = Some(rest.to_string());
            }
            "trustedusercakeys" => self.user_authorities = Some(absolute(one()?)?),
            "authorizedprincipalsfile" => self.principals_file = Some(one()?.to_string()),
            "revokedkeys" => self.revoked_keys = Some(absolute(one()?)?),
            "authorizedkeyscommand" => self.keys_command = Some(absolute(rest)?),
            "authorizedkeyscommanduser" => self.keys_command_user = Some(one()?.to_string()),
            "permittty" => self.tty = Some(yes()?),
            "permitexec" => self.exec = Some(yes()?),
            "sftpenabled" => self.sftp = Some(yes()?),
            "allowtcpforwarding" => {
                let (local, remote) = forwarding(one()?)?;
                self.local_forwarding = Some(local);
                self.remote_forwarding = Some(remote);
            }
            "allowremoteforwarding" => self.remote_forwarding = Some(yes()?),
            "allowagentforwarding" => self.agent = Some(yes()?),
            "gatewayports" => self.gateway_ports = Some(yes()?),
            "permitopen" => self.open = Some(places(values, false)?),
            "permitlisten" => self.listen = Some(places(values, true)?),
            _ => return Ok(false),
        }
        Ok(true)
    }

    /// Take from `other` what is not set here.
    fn fill(&mut self, other: &Self) {
        macro_rules! fill {
            ($($field:ident)*) => {
                $(if self.$field.is_none() {
                    self.$field.clone_from(&other.$field);
                })*
            };
        }
        fill!(keys_files allow_users deny_users allow_groups deny_groups root_login command
            chroot user_authorities principals_file revoked_keys keys_command keys_command_user
            tty exec sftp local_forwarding remote_forwarding agent gateway_ports open listen);
    }

    /// The limits of a login under these rules and the options of its key.
    pub fn limits(&self, defaults: &Limits, key: KeyOptions) -> Limits {
        let forced = self
            .command
            .as_ref()
            .filter(|command| *command != "none")
            .cloned();
        let mut limits = Limits {
            tty: self.tty.unwrap_or(defaults.tty) && key.tty,
            exec: self.exec.unwrap_or(defaults.exec),
            sftp: self.sftp.unwrap_or(defaults.sftp),
            local_forwarding: self.local_forwarding.unwrap_or(defaults.local_forwarding)
                && key.forwarding,
            remote_forwarding: self.remote_forwarding.unwrap_or(defaults.remote_forwarding)
                && key.forwarding,
            agent: self.agent.unwrap_or(defaults.agent) && key.agent,
            gateway_ports: self.gateway_ports.unwrap_or(defaults.gateway_ports),
            command: forced.or(key.command),
            open: self.open.iter().cloned().collect(),
            listen: self.listen.iter().cloned().collect(),
        };
        limits
            .open
            .extend((!key.open.is_empty()).then_some(key.open));
        limits
            .listen
            .extend((!key.listen.is_empty()).then_some(key.listen));
        limits
    }

    fn names_groups(&self) -> bool {
        self.allow_groups.is_some() || self.deny_groups.is_some()
    }

    /// Whether this user may log in at all, in OpenSSH's order.
    pub fn admits(&self, user: &str, groups: &[String], peer: IpAddr) -> Result<()> {
        let user_in = |list: &Option<Vec<String>>| -> Result<bool> {
            for entry in list.iter().flatten() {
                if user_matches(entry, user, peer)? {
                    return Ok(true);
                }
            }
            Ok(false)
        };
        let group_in = |list: &Option<Vec<String>>| {
            list.iter()
                .flatten()
                .any(|entry| groups.iter().any(|group| wildcard(entry, group)))
        };
        if user_in(&self.deny_users)? {
            bail!("in DenyUsers");
        }
        if self.allow_users.is_some() && !user_in(&self.allow_users)? {
            bail!("not in AllowUsers");
        }
        if group_in(&self.deny_groups) {
            bail!("a group is in DenyGroups");
        }
        if self.allow_groups.is_some() && !group_in(&self.allow_groups) {
            bail!("no group is in AllowGroups");
        }
        Ok(())
    }

    /// These settings in the form of a config file.
    pub fn describe(&self) -> Vec<String> {
        let mut lines = Vec::new();
        let mut add = |name: &str, value: Option<String>| {
            lines.extend(value.map(|value| format!("{name} {value}")));
        };
        let words = |list: &Option<Vec<String>>| list.as_ref().map(|list| list.join(" "));
        let yes = |value: Option<bool>| value.map(|yes| if yes { "yes" } else { "no" }.to_string());
        let places = |list: &Option<Vec<Place>>| {
            list.as_ref().map(|list| {
                if list.is_empty() {
                    return "none".to_string();
                }
                let list = list.iter().map(Place::describe);
                list.collect::<Vec<_>>().join(" ")
            })
        };
        add("AuthorizedKeysFile", words(&self.keys_files));
        add("DenyUsers", words(&self.deny_users));
        add("AllowUsers", words(&self.allow_users));
        add("DenyGroups", words(&self.deny_groups));
        add("AllowGroups", words(&self.allow_groups));
        add(
            "PermitRootLogin",
            self.root_login.map(|value| {
                match value {
                    RootLogin::Yes => "prohibit-password",
                    RootLogin::ForcedCommandsOnly => "forced-commands-only",
                    RootLogin::No => "no",
                }
                .to_string()
            }),
        );
        add("ForceCommand", self.command.clone());
        add("ChrootDirectory", self.chroot.clone());
        add("TrustedUserCAKeys", self.user_authorities.clone());
        add("AuthorizedPrincipalsFile", self.principals_file.clone());
        add("RevokedKeys", self.revoked_keys.clone());
        add("AuthorizedKeysCommand", self.keys_command.clone());
        add("AuthorizedKeysCommandUser", self.keys_command_user.clone());
        add("PermitTTY", yes(self.tty));
        add("PermitExec", yes(self.exec));
        add("SftpEnabled", yes(self.sftp));
        // The second line sets the other direction again.
        add("AllowTcpForwarding", yes(self.local_forwarding));
        add("AllowRemoteForwarding", yes(self.remote_forwarding));
        add("AllowAgentForwarding", yes(self.agent));
        add("GatewayPorts", yes(self.gateway_ports));
        add("PermitOpen", places(&self.open));
        add("PermitListen", places(&self.listen));
        lines
    }
}

/// Without the value that turns a setting off.
pub fn unless_none(value: &Option<String>) -> Option<&str> {
    value.as_deref().filter(|value| *value != "none")
}

fn absolute(path: &str) -> Result<String> {
    if path != "none" && !path.starts_with('/') {
        bail!("expected an absolute path or none");
    }
    Ok(path.to_string())
}

/// Whether forwards to and from the server are allowed.
pub fn forwarding(value: &str) -> Result<(bool, bool)> {
    Ok(match value.to_ascii_lowercase().as_str() {
        "yes" | "all" | "true" | "on" | "1" => (true, true),
        "no" | "false" | "off" | "0" => (false, false),
        "local" => (true, false),
        "remote" => (false, true),
        other => bail!("expected yes, no, local or remote, got {other}"),
    })
}

/// Lists over several lines add up.
fn add_names(list: &mut Option<Vec<String>>, values: &[&str], users: bool) -> Result<()> {
    for value in values {
        // A pattern that is not understood must not let anybody in.
        if value.contains(['!', ',', '"']) {
            bail!("no name or pattern: {value}");
        }
        if users && let Some((_, source)) = value.rsplit_once('@') {
            address_pattern(source)?;
        }
    }
    list.get_or_insert_default()
        .extend(values.iter().map(ToString::to_string));
    Ok(())
}

/// `name` or `name@address`, both with wildcards.
fn user_matches(entry: &str, user: &str, peer: IpAddr) -> Result<bool> {
    match entry.rsplit_once('@') {
        None => Ok(wildcard(entry, user)),
        Some((name, source)) => Ok(wildcard(name, user) && address_pattern(source)?.covers(peer)),
    }
}

/// `*` is any text and `?` any one character.
fn wildcard(pattern: &str, text: &str) -> bool {
    let (pattern, text): (Vec<_>, Vec<_>) = (pattern.chars().collect(), text.chars().collect());
    let (mut at, mut next) = (0, 0);
    let mut star = None;
    while next < text.len() {
        match pattern.get(at) {
            Some('*') => {
                star = Some((at, next));
                at += 1;
            }
            Some(letter) if *letter == '?' || *letter == text[next] => {
                at += 1;
                next += 1;
            }
            _ => {
                // Let the last `*` take one character more.
                let Some((star_at, taken)) = star else {
                    return false;
                };
                star = Some((star_at, taken + 1));
                at = star_at + 1;
                next = taken + 1;
            }
        }
    }
    pattern[at..].iter().all(|letter| *letter == '*')
}

enum AddressPattern<'a> {
    Network(Network),
    Text(&'a str),
}

impl AddressPattern<'_> {
    fn covers(&self, address: IpAddr) -> bool {
        match self {
            Self::Network(network) => network.contains(address),
            Self::Text(pattern) => wildcard(
                &pattern.to_ascii_lowercase(),
                &address.to_canonical().to_string(),
            ),
        }
    }
}

/// Whether the `from` list of a key has this address. Names of hosts are not looked
/// up, so one never matches. After a `!` that would let everybody in, and so it is
/// an error there, as a network that cannot be read is everywhere.
fn from_covers(list: &str, peer: IpAddr) -> Result<bool> {
    in_signed_list(list, |entry, negated| match address_pattern(entry) {
        Ok(pattern) => Ok(pattern.covers(peer)),
        Err(err) if negated || entry.contains('/') => Err(err),
        Err(_) => Ok(false),
    })
}

/// A network, an address, or an address with wildcards.
fn address_pattern(text: &str) -> Result<AddressPattern<'_>> {
    if let Ok(network) = text.parse::<Network>() {
        return Ok(AddressPattern::Network(network));
    }
    let address = text
        .chars()
        .all(|letter| letter.is_ascii_hexdigit() || matches!(letter, '.' | ':' | '*' | '?'));
    if !address || !text.contains(['*', '?']) {
        bail!("{text} is no address, network or address pattern");
    }
    Ok(AddressPattern::Text(text))
}

/// Whether a list with `,` between its entries names something. An entry with `!`
/// that matches decides against it.
fn in_list(list: &str, mut matches: impl FnMut(&str) -> Result<bool>) -> Result<bool> {
    in_signed_list(list, |entry, _| matches(entry))
}

/// The same, for a check that has to know whether the entry has a `!`.
fn in_signed_list(list: &str, mut matches: impl FnMut(&str, bool) -> Result<bool>) -> Result<bool> {
    let mut found = false;
    for entry in list.split(',') {
        let (entry, negated) = match entry.strip_prefix('!') {
            Some(entry) => (entry, true),
            None => (entry, false),
        };
        if entry.is_empty() {
            bail!("an empty entry in {list}");
        }
        if matches(entry, negated)? {
            if negated {
                return Ok(false);
            }
            found = true;
        }
    }
    Ok(found)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
enum Criterion {
    User(String),
    Group(String),
    Address(String),
}

/// A `Match` line and the settings up to the next one.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MatchBlock {
    /// All of them have to hold. None at all is `Match all`.
    criteria: Vec<Criterion>,
    pub rules: Rules,
}

impl MatchBlock {
    pub fn parse(values: &[&str]) -> Result<Self> {
        let mut criteria = Vec::new();
        if values.is_empty() {
            bail!("expected a value");
        }
        if !matches!(values, [all] if all.eq_ignore_ascii_case("all")) {
            let (pairs, []) = values.as_chunks::<2>() else {
                bail!("expected all, or User, Group or Address with a list each");
            };
            for [name, list] in pairs {
                let list = list.to_string();
                // Finds an entry that cannot be read now, and not at a login.
                in_list(&list, |_| Ok(false))?;
                criteria.push(match name.to_ascii_lowercase().as_str() {
                    "user" => Criterion::User(list),
                    "group" => Criterion::Group(list),
                    "address" => {
                        in_list(&list, |entry| address_pattern(entry).map(|_| false))?;
                        Criterion::Address(list)
                    }
                    other => bail!("Match {other} is not supported"),
                });
            }
        }
        Ok(Self {
            criteria,
            rules: Rules::default(),
        })
    }

    fn holds(&self, user: &str, groups: &[String], peer: IpAddr) -> Result<bool> {
        for criterion in &self.criteria {
            let holds = match criterion {
                Criterion::User(list) => in_list(list, |entry| Ok(wildcard(entry, user)))?,
                Criterion::Group(list) => in_list(list, |entry| {
                    Ok(groups.iter().any(|group| wildcard(entry, group)))
                })?,
                Criterion::Address(list) => {
                    in_list(list, |entry| Ok(address_pattern(entry)?.covers(peer)))?
                }
            };
            if !holds {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub fn describe(&self) -> Vec<String> {
        let mut line = "Match".to_string();
        for criterion in &self.criteria {
            let (name, list) = match criterion {
                Criterion::User(list) => ("User", list),
                Criterion::Group(list) => ("Group", list),
                Criterion::Address(list) => ("Address", list),
            };
            line += &format!(" {name} {list}");
        }
        if self.criteria.is_empty() {
            line += " all";
        }
        let rules = self.rules.describe();
        let rules = rules.into_iter().map(|rule| format!("    {rule}"));
        std::iter::once(line).chain(rules).collect()
    }
}

/// Whether the groups of a user make a difference.
pub fn need_groups(rules: &Rules, blocks: &[MatchBlock]) -> bool {
    rules.names_groups()
        || blocks.iter().any(|block| {
            block.rules.names_groups()
                || block
                    .criteria
                    .iter()
                    .any(|criterion| matches!(criterion, Criterion::Group(_)))
        })
}

/// The rules for one login. As in OpenSSH a block goes before the settings outside
/// of all blocks, and an earlier block before a later one.
pub fn rules_for(
    rules: &Rules,
    blocks: &[MatchBlock],
    user: &str,
    groups: &[String],
    peer: IpAddr,
) -> Result<Rules> {
    let mut all = Rules::default();
    for block in blocks {
        if block.holds(user, groups, peer)? {
            all.fill(&block.rules);
        }
    }
    all.fill(rules);
    Ok(all)
}

/// The options in front of a key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KeyOptions {
    from: Option<String>,
    expires: Option<u64>,
    /// The key opens no login itself, but signs the certificates that do.
    authority: bool,
    /// The names that a certificate may be for, instead of the user's.
    principals: Option<String>,
    tty: bool,
    forwarding: bool,
    agent: bool,
    pub command: Option<String>,
    open: Vec<Place>,
    listen: Vec<Place>,
}

impl Default for KeyOptions {
    fn default() -> Self {
        Self {
            from: None,
            expires: None,
            authority: false,
            principals: None,
            tty: true,
            forwarding: true,
            agent: true,
            command: None,
            open: Vec::new(),
            listen: Vec::new(),
        }
    }
}

impl KeyOptions {
    /// An option that is not known is an error, because it may be a limit.
    fn parse(text: &str) -> Result<Self> {
        let mut options = Self::default();
        for option in split_options(text)? {
            let (name, value) = match option.split_once('=') {
                Some((name, value)) => (name, Some(unquote(value)?)),
                None => (option, None),
            };
            match (name.to_ascii_lowercase().as_str(), value) {
                ("restrict", None) => {
                    options.tty = false;
                    options.forwarding = false;
                    options.agent = false;
                }
                ("pty", None) => options.tty = true,
                ("no-pty", None) => options.tty = false,
                ("port-forwarding", None) => options.forwarding = true,
                ("no-port-forwarding", None) => options.forwarding = false,
                ("agent-forwarding", None) => options.agent = true,
                ("no-agent-forwarding", None) => options.agent = false,
                // What they are about does not exist in this server.
                (
                    "x11-forwarding"
                    | "no-x11-forwarding"
                    | "user-rc"
                    | "no-user-rc"
                    | "no-touch-required",
                    None,
                )
                | ("environment" | "tunnel", Some(_)) => {}
                ("cert-authority", None) => options.authority = true,
                ("principals", Some(value)) if options.principals.is_none() => {
                    options.principals = Some(value);
                }
                ("command", Some(value)) if options.command.is_none() => {
                    options.command = Some(value);
                }
                ("from", Some(value)) if options.from.is_none() => {
                    options.from = Some(value);
                }
                ("permitopen", Some(value)) => options.open.push(Place::parse(&value, false)?),
                ("permitlisten", Some(value)) => options.listen.push(Place::parse(&value, true)?),
                ("expiry-time", Some(value)) => {
                    let time = parse_time(&value)?;
                    let earliest = options.expires.map_or(time, |other| other.min(time));
                    options.expires = Some(earliest);
                }
                _ => bail!("the option {name} is unknown, wrong or there twice"),
            }
        }
        if options.principals.is_some() && !options.authority {
            bail!("principals without cert-authority");
        }
        Ok(options)
    }

    /// What a certificate allows from there. What it does not mention is off.
    pub fn of_certificate(
        critical: &BTreeMap<String, String>,
        extensions: &BTreeMap<String, String>,
        peer: IpAddr,
    ) -> Result<Self> {
        let mut options = Self {
            tty: extensions.contains_key("permit-pty"),
            forwarding: extensions.contains_key("permit-port-forwarding"),
            agent: extensions.contains_key("permit-agent-forwarding"),
            ..Self::default()
        };
        for (name, value) in critical {
            match name.as_str() {
                "force-command" => options.command = Some(value.clone()),
                "source-address" => {
                    if !in_list(value, |entry| Ok(entry.parse::<Network>()?.contains(peer)))? {
                        bail!("the certificate is not for this address");
                    }
                }
                // That is what critical means.
                other => bail!("the certificate has the unknown option {other}"),
            }
        }
        Ok(options)
    }

    /// Whether the line is for this: a key, or a certificate for these names that
    /// the key has signed.
    fn check_use(&self, user: &str, certificate: Option<&[String]>) -> Result<()> {
        match (certificate, &self.principals) {
            (None, _) if self.authority => bail!("the key only signs certificates"),
            (None, _) => Ok(()),
            (Some(_), _) if !self.authority => bail!("the key does not sign certificates"),
            (Some(names), Some(list)) if list.split(',').any(|name| has(names, name)) => Ok(()),
            (Some(names), None) if has(names, user) => Ok(()),
            _ => bail!("the certificate is for others"),
        }
    }

    /// The options of a certificate together with those of what approved it.
    pub fn and(mut self, other: Self) -> Result<Self> {
        self.tty &= other.tty;
        self.forwarding &= other.forwarding;
        self.agent &= other.agent;
        if self.command.is_some() && other.command.is_some() && self.command != other.command {
            bail!("the certificate and the user want different commands");
        }
        self.command = self.command.or(other.command);
        // A certificate has no such lists.
        self.open.extend(other.open);
        self.listen.extend(other.listen);
        Ok(self)
    }

    fn check(&self, peer: IpAddr, now: u64) -> Result<()> {
        if self.expires.is_some_and(|time| now >= time) {
            bail!("the key has expired");
        }
        if let Some(list) = &self.from
            && !from_covers(list, peer)?
        {
            bail!("the key is not for this address");
        }
        Ok(())
    }
}

fn has(names: &[String], name: &str) -> bool {
    names.iter().any(|own| own == name)
}

/// The options with `,` between them, outside of quotes.
fn split_options(text: &str) -> Result<Vec<&str>> {
    let mut options = Vec::new();
    let (mut start, mut quoted, mut escaped) = (0, false, false);
    for (index, letter) in text.char_indices() {
        match letter {
            '"' if !escaped => quoted = !quoted,
            ',' if !quoted => {
                options.push(&text[start..index]);
                start = index + 1;
            }
            _ => {}
        }
        escaped = letter == '\\' && !escaped;
    }
    options.push(&text[start..]);
    if quoted || options.iter().any(|option| option.is_empty()) {
        bail!("options that cannot be read");
    }
    Ok(options)
}

fn unquote(value: &str) -> Result<String> {
    let inner = value
        .strip_prefix('"')
        .and_then(|value| value.strip_suffix('"'))
        .context("the value of an option needs quotes")?;
    Ok(inner.replace("\\\"", "\""))
}

/// The options and the key of a line. The key keeps its type and its data only.
pub fn split_key_line(line: &str, is_key: impl Fn(&str) -> bool) -> Option<(&str, String)> {
    let key = |text: &str| {
        let mut words = text.split_whitespace();
        let key = format!("{} {}", words.next()?, words.next()?);
        is_key(&key).then_some(key)
    };
    let line = line.trim();
    if let Some(key) = key(line) {
        return Some(("", key));
    }
    let (mut quoted, mut escaped) = (false, false);
    for (index, letter) in line.char_indices() {
        match letter {
            '"' if !escaped => quoted = !quoted,
            letter if letter.is_whitespace() && !quoted => {
                return Some((&line[..index], key(&line[index..])?));
            }
            _ => {}
        }
        escaped = letter == '\\' && !escaped;
    }
    None
}

/// The login that a line with options may be for.
#[derive(Clone, Copy)]
pub struct Attempt<'a> {
    pub user: &'a str,
    pub peer: IpAddr,
    /// Seconds since 1970.
    pub now: u64,
    /// The names in a certificate, if the login is with one.
    pub certificate: Option<&'a [String]>,
}

impl Attempt<'_> {
    /// The options in front of a key for this login, or why it is not approved.
    pub fn key_options(&self, text: &str) -> Result<KeyOptions> {
        let options = self.other_options(text)?;
        options.check_use(self.user, self.certificate)?;
        Ok(options)
    }

    /// The same for the options in front of a name in a principals file.
    pub fn other_options(&self, text: &str) -> Result<KeyOptions> {
        if text.is_empty() {
            return Ok(KeyOptions::default());
        }
        let options = KeyOptions::parse(text)?;
        options.check(self.peer, self.now)?;
        Ok(options)
    }
}

/// `YYYYMMDD[HHMM[SS]]` as seconds since 1970, in UTC with or without a `Z`.
fn parse_time(text: &str) -> Result<u64> {
    let digits = text.strip_suffix(['Z', 'z']).unwrap_or(text);
    if !matches!(digits.len(), 8 | 12 | 14) || !digits.bytes().all(|digit| digit.is_ascii_digit()) {
        bail!("{text} is not YYYYMMDD[HHMM[SS]]");
    }
    let part = |from: usize, length: usize| -> i64 {
        digits
            .get(from..from + length)
            .and_then(|part| part.parse().ok())
            .unwrap_or(0)
    };
    let (year, month, day) = (part(0, 4), part(4, 2), part(6, 2));
    let (hour, minute, second) = (part(8, 2), part(10, 2), part(12, 2));
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days_in_month = match month {
        2 if leap => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    };
    if year < 1970
        || !(1..=12).contains(&month)
        || !(1..=days_in_month).contains(&day)
        || hour > 23
        || minute > 59
        || second > 60
    {
        bail!("{text} is no date");
    }
    // Years that begin in March have their leap day at the end.
    let (year, month) = if month > 2 {
        (year, month - 3)
    } else {
        (year - 1, month + 9)
    };
    let days =
        year * 365 + year / 4 - year / 100 + year / 400 + (month * 153 + 2) / 5 + day - 1 - 719_468;
    Ok(((days * 24 + hour) * 60 + minute) as u64 * 60 + second as u64)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    fn key_options(text: &str, peer: IpAddr, now: u64) -> Result<KeyOptions> {
        Attempt {
            user: "admin",
            peer,
            now,
            certificate: None,
        }
        .key_options(text)
    }

    fn rules(text: &str) -> Rules {
        let mut rules = Rules::default();
        for line in text.lines() {
            let (name, rest) = line.trim().split_once(' ').unwrap();
            let values = rest.split_whitespace().collect::<Vec<_>>();
            assert!(rules.set(name, rest, &values).unwrap(), "{line}");
        }
        rules
    }

    fn limits(rules: &Rules, options: &str) -> Limits {
        rules.limits(&Limits::default(), KeyOptions::parse(options).unwrap())
    }

    #[test]
    fn wildcards_match_whole_texts() {
        for (pattern, text, expected) in [
            ("admin", "admin", true),
            ("admin", "admin2", false),
            ("a*n", "admin", true),
            ("*", "", true),
            ("?", "", false),
            ("a?min", "admin", true),
            ("*a*b*c", "xaybzbc", true),
            ("*a*b*c", "xaybzb", false),
        ] {
            assert_eq!(wildcard(pattern, text), expected, "{pattern} {text}");
        }
    }

    #[test]
    fn the_source_of_a_key_is_checked() {
        for (from, address, expected) in [
            ("10.0.0.0/8", "10.1.2.3", true),
            ("10.0.0.0/8", "::ffff:10.1.2.3", true),
            ("10.0.0.0/8", "11.1.2.3", false),
            ("192.0.2.?", "192.0.2.7", true),
            ("192.0.2.?", "192.0.2.77", false),
            ("192.0.2.*,!192.0.2.7", "192.0.2.7", false),
            ("!192.0.2.7,192.0.2.*", "192.0.2.8", true),
            ("!192.0.2.7", "192.0.2.8", false),
            ("2001:db8::/32", "2001:db8::1", true),
            ("host.example.com,10.*", "10.0.0.1", true),
        ] {
            let options = format!("from=\"{from}\"");
            let found = key_options(&options, peer(address), 0);
            assert_eq!(found.is_ok(), expected, "{from} {address}");
        }
        // Names are not looked up, and a wrong mask is not an address that never is.
        for bad in [
            "host.example.com",
            "*,!bad.example.com",
            "*,!10.0.0.1/8",
            "",
        ] {
            let options = format!("from=\"{bad}\"");
            assert!(key_options(&options, peer("10.0.0.1"), 0).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_can_expire() {
        assert_eq!(parse_time("19700101").unwrap(), 0);
        assert_eq!(parse_time("20000229Z").unwrap(), 951_782_400);
        assert_eq!(parse_time("202612241030").unwrap(), 1_798_108_200);
        assert_eq!(parse_time("20261224103015Z").unwrap(), 1_798_108_215);
        for bad in [
            "",
            "2026",
            "20261301",
            "20260229",
            "202612242400",
            "2026122x",
        ] {
            assert!(parse_time(bad).is_err(), "{bad}");
        }
        let options = "expiry-time=\"20000229\",expiry-time=\"20300101\"";
        assert!(key_options(options, peer("::1"), 951_782_399).is_ok());
        assert!(key_options(options, peer("::1"), 951_782_400).is_err());
    }

    #[test]
    fn key_options_are_read_as_openssh_does() {
        let options =
            KeyOptions::parse(r#"No-Pty,command="echo \"a, b\"",permitopen="[::1]:80""#).unwrap();
        assert_eq!(options.command.as_deref(), Some("echo \"a, b\""));
        assert!(!options.tty && options.forwarding);
        assert_eq!(options.open, [Place::parse("[::1]:80", false).unwrap()]);
        let options = KeyOptions::parse("restrict,pty").unwrap();
        assert!(options.tty && !options.forwarding);
        for bad in [
            "",
            "no-pty,",
            "principals=\"a\"",
            "verify-required",
            "command=ls",
            "command=\"ls",
            "command=\"a\",command=\"b\"",
            "permitopen=\"80\"",
            "permitopen=\"::1:80\"",
            "future-limit",
            "restrict=\"no\"",
        ] {
            assert!(KeyOptions::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_certificate_is_for_the_names_in_it() {
        let names = ["admin".to_string(), "ops".to_string()];
        let attempt = |user, certificate| Attempt {
            user,
            peer: peer("10.0.0.1"),
            now: 0,
            certificate,
        };
        for (options, user, with_certificate, expected) in [
            ("cert-authority", "admin", true, true),
            ("cert-authority", "root", true, false),
            ("cert-authority,principals=\"x,ops\"", "root", true, true),
            ("cert-authority,principals=\"x\"", "admin", true, false),
            ("cert-authority", "admin", false, false),
            ("", "admin", true, false),
        ] {
            let certificate = with_certificate.then_some(&names[..]);
            let found = attempt(user, certificate).key_options(options);
            assert_eq!(found.is_ok(), expected, "{options} {user}");
        }
    }

    #[test]
    fn a_certificate_allows_what_it_says() {
        let map = |entries: &[(&str, &str)]| {
            let entries = entries.iter();
            entries
                .map(|(name, value)| (name.to_string(), value.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        let read = |critical: &[(&str, &str)], extensions: &[(&str, &str)]| {
            KeyOptions::of_certificate(&map(critical), &map(extensions), peer("10.0.0.1"))
        };
        let bare = read(&[], &[]).unwrap();
        assert!(!bare.tty && !bare.forwarding && !bare.agent && bare.command.is_none());
        let full = read(
            &[("force-command", "ls"), ("source-address", "10.0.0.0/8")],
            &[
                ("permit-pty", ""),
                ("permit-port-forwarding", ""),
                ("permit-agent-forwarding", ""),
                ("x@y", ""),
            ],
        )
        .unwrap();
        assert!(full.tty && full.forwarding && full.agent);
        assert!(!KeyOptions::parse("restrict").unwrap().agent);
        assert!(KeyOptions::parse("restrict,agent-forwarding").unwrap().agent);
        assert!(!limits(&rules("AllowAgentForwarding no"), "").agent);
        for bad in [("source-address", "192.0.2.0/24"), ("verify-required", "")] {
            assert!(read(&[bad], &[]).is_err(), "{bad:?}");
        }
        let line = |text| KeyOptions::parse(text).unwrap();
        let both = full.clone().and(line("no-pty")).unwrap();
        assert!(!both.tty && both.forwarding && both.command.as_deref() == Some("ls"));
        assert!(full.clone().and(line("command=\"ls\"")).is_ok());
        assert!(full.and(line("command=\"id\"")).is_err());
    }

    #[test]
    fn finds_the_key_behind_the_options() {
        let split = |line| split_key_line(line, |key| key.starts_with("ssh-ed25519 "));
        let key = "ssh-ed25519 AAAA".to_string();
        assert_eq!(split("ssh-ed25519  AAAA a b c"), Some(("", key.clone())));
        assert_eq!(
            split("command=\"a b \\\" c\",no-pty \tssh-ed25519 AAAA x"),
            Some(("command=\"a b \\\" c\",no-pty", key))
        );
        assert_eq!(split("command=\"a ssh-ed25519 AAAA"), None);
        assert_eq!(split("no-pty"), None);
    }

    #[test]
    fn forwards_need_every_list() {
        let both = limits(
            &rules("PermitOpen db:5432 [::1]:* web:80"),
            "permitopen=\"db:*\",permitopen=\"other:80\",permitlisten=\"8080\"",
        );
        assert!(both.check_open("DB", 5432).is_ok());
        for (host, port) in [("db", 80), ("web", 80), ("other", 80), ("::1", 1)] {
            assert!(both.check_open(host, port).is_err(), "{host}:{port}");
        }
        assert_eq!(both.listen_address("0.0.0.0", 8080).unwrap(), "localhost");
        assert!(both.listen_address("localhost", 0).is_err());
        let none = limits(&rules("PermitOpen none\nPermitListen any"), "pty");
        assert!(none.check_open("db", 5432).is_err());
        assert!(none.listen_address("localhost", 0).is_ok());
        let off = limits(&rules("AllowTcpForwarding remote\nGatewayPorts yes"), "pty");
        assert!(off.check_open("db", 5432).is_err());
        assert_eq!(off.listen_address("", 0).unwrap(), "");
    }

    #[test]
    fn a_forced_command_replaces_every_other() {
        let run = |limits: &Limits, tty, command: Option<&str>| {
            let mut command = command.map(String::from);
            let mut env = BTreeMap::from([("SSH_ORIGINAL_COMMAND".to_string(), "x".to_string())]);
            limits.apply(tty, &mut command, &mut env)?;
            anyhow::Ok((command, env.remove("SSH_ORIGINAL_COMMAND")))
        };
        let text = |text: &str| Some(text.to_string());
        let key = limits(&Rules::default(), "command=\"mine\",no-pty");
        assert_eq!(
            run(&key, false, Some("ls")).unwrap(),
            (text("mine"), text("ls"))
        );
        assert_eq!(run(&key, false, None).unwrap(), (text("mine"), None));
        assert!(run(&key, true, None).is_err());
        assert!(key.check_sftp().is_err());
        let settings = limits(
            &rules("ForceCommand theirs -a\nPermitExec no"),
            "command=\"mine\"",
        );
        assert_eq!(
            run(&settings, false, None).unwrap(),
            (text("theirs -a"), None)
        );
        let sftp = limits(&rules("ForceCommand internal-sftp"), "pty");
        assert!(sftp.check_sftp().is_ok() && run(&sftp, false, None).is_err());
        let open = limits(&rules("ForceCommand none"), "pty");
        assert_eq!(run(&open, true, Some("ls")).unwrap(), (text("ls"), None));
        let shell_only = limits(&rules("PermitExec no"), "pty");
        assert!(run(&shell_only, true, None).is_ok() && run(&shell_only, true, Some("a")).is_err());
    }

    #[test]
    fn the_first_block_that_matches_wins() {
        let mut blocks = Vec::new();
        for (line, text) in [
            (
                "User admin,!root Address 10.0.0.0/8",
                "PermitTTY yes\nAllowUsers admin",
            ),
            ("Group wheel,adm*", "PermitTTY no\nForceCommand ls"),
            ("all", "ForceCommand none"),
        ] {
            let mut block =
                MatchBlock::parse(&line.split_whitespace().collect::<Vec<_>>()).unwrap();
            block.rules = rules(text);
            assert_eq!(block.describe()[0], format!("Match {line}"));
            blocks.push(block);
        }
        let base = rules("ForceCommand base\nDenyUsers guest");
        assert!(need_groups(&base, &blocks) && !need_groups(&base, &blocks[2..]));
        let groups = ["users".to_string(), "admins".to_string()];
        let find = |user, address| rules_for(&base, &blocks, user, &groups, peer(address)).unwrap();
        let found = find("admin", "10.0.0.1");
        assert_eq!(
            (found.tty, found.command.as_deref()),
            (Some(true), Some("ls"))
        );
        assert_eq!(found.deny_users, base.deny_users);
        assert_eq!(find("admin", "192.0.2.1").tty, Some(false));
        let nobody = rules_for(&base, &blocks, "root", &[], peer("10.0.0.1")).unwrap();
        assert_eq!(
            (nobody.tty, nobody.command.as_deref()),
            (None, Some("none"))
        );
        for bad in [
            "",
            "User",
            "Host a",
            "all User a",
            "User a,",
            "Address host",
        ] {
            let words = bad.split_whitespace().collect::<Vec<_>>();
            assert!(MatchBlock::parse(&words).is_err(), "{bad}");
        }
    }

    #[test]
    fn deny_goes_before_allow() {
        let groups = ["wheel".to_string()];
        let admits =
            |text: &str, user: &str| rules(text).admits(user, &groups, peer("10.0.0.1")).is_ok();
        assert!(admits("AllowUsers a* root", "admin"));
        assert!(!admits("AllowUsers a*\nDenyUsers admin", "admin"));
        assert!(admits("AllowUsers admin@10.0.0.*", "admin"));
        assert!(!admits("AllowUsers admin@10.1.0.0/16", "admin"));
        assert!(admits("AllowGroups wh*", "admin"));
        assert!(!admits("AllowGroups users", "admin"));
        assert!(!admits("AllowGroups wheel\nDenyGroups w*", "admin"));
        let mut rules = Rules::default();
        for bad in ["!admin", "admin@host", "a,b"] {
            assert!(rules.set("AllowUsers", bad, &[bad]).is_err(), "{bad}");
        }
        assert!(!rules.set("Port", "22", &["22"]).unwrap());
    }

    #[test]
    fn described_rules_are_the_rules() {
        let text = "AuthorizedKeysFile a b\nDenyUsers x\nAllowUsers y z@10.0.0.0/8\n\
            PermitRootLogin forced-commands-only\nForceCommand echo # a\nChrootDirectory %h\n\
            PermitTTY no\nAllowTcpForwarding local\nPermitOpen [::1]:80 *:*\nPermitListen none\n\
            TrustedUserCAKeys /ca\nAuthorizedPrincipalsFile /p/%u\nRevokedKeys none\n\
            AuthorizedKeysCommand /bin/keys %u\nAuthorizedKeysCommandUser nobody";
        let first = rules(text);
        assert_eq!(rules(&first.describe().join("\n")), first);
    }
}
