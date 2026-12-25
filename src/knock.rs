//! Single-packet authorisation: the SSH port is closed to an address until a signed
//! UDP packet, a knock, comes from there (glennswest/stormshell-admin#66).
//!
//! A knock is a line and OpenSSH's signature of that line, with its newline, for the
//! namespace `knock@stormssh`:
//!
//! ```text
//! stormssh-knock 1 <seconds since 1970> <32 random hexadecimal digits>
//! -----BEGIN SSH SIGNATURE-----
//! ```
//!
//! Nothing is ever answered. On Linux the kernel drops what others send to the port,
//! by a filter at the listening socket, so that to them no port is there. A connection
//! that is made takes the filter of that moment with it, in which its own address is
//! open, so it goes on when the time is over.

use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use log::{error, warn};
use russh::keys::ssh_key::{Algorithm, HashAlg, PublicKey, SshSig};
use tokio::net::{TcpListener, UdpSocket};

use crate::sshd::is_short_rsa_key;

const NAMESPACE: &str = "knock@stormssh";
const FIRST_WORDS: [&str; 2] = ["stormssh-knock", "1"];
/// One with an RSA key of 8192 bits is shorter.
const MAX_PACKET: usize = 4096;
/// How far the clocks may be apart, in seconds. For this long a knock is remembered.
const MAX_SKEW: u64 = 120;
/// Addresses that are open at the same time. The kernel limits the size of a filter.
const MAX_OPEN: usize = 128;
const MAX_REMEMBERED: usize = 4096;
/// Signatures to verify in a second. Only a known key gets that far, but such a key is
/// not secret.
const MAX_CHECKS: u32 = 100;

/// What came of a packet.
#[derive(Debug)]
pub enum Knock {
    Opened {
        source: IpAddr,
        key: String,
    },
    Refused {
        source: IpAddr,
        reason: &'static str,
    },
    Failed(io::Error),
}

/// Whose knocks count, and for whom the port is open.
pub struct Guard {
    keys: Vec<PublicKey>,
    open_time: Duration,
    started: Instant,
    open: HashMap<IpAddr, Instant>,
    /// Random parts of the knocks that were used, with the time when their own is over.
    used: HashMap<String, u64>,
    checks: (Instant, u32),
}

impl Guard {
    /// `text` has a public key on each line. A line that is something else is an error,
    /// because who wrote it expects it to do something.
    pub fn new(text: &str, required_rsa_size: u32, open_time: Duration) -> Result<Self> {
        let mut keys = Vec::new();
        for (index, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let key = PublicKey::from_openssh(line)
                .with_context(|| format!("line {} is no public key", index + 1))?;
            if is_short_rsa_key(key.key_data(), required_rsa_size) {
                bail!("the key on line {} is too short", index + 1);
            }
            keys.push(key);
        }
        if keys.is_empty() {
            bail!("there is no key in it, so nobody could connect");
        }
        let now = Instant::now();
        Ok(Self {
            keys,
            open_time,
            started: now,
            open: HashMap::new(),
            used: HashMap::new(),
            checks: (now, 0),
        })
    }

    pub fn read(path: &Path, required_rsa_size: u32, open_time: Duration) -> Result<Self> {
        std::fs::read_to_string(path)
            .map_err(anyhow::Error::from)
            .and_then(|text| Self::new(&text, required_rsa_size, open_time))
            .with_context(|| format!("KnockKeysFile {}", path.display()))
    }

    pub fn is_open(&self, source: IpAddr, now: Instant) -> bool {
        self.open
            .get(&source.to_canonical())
            .is_some_and(|end| *end > now)
    }

    /// Open the port for the address if the packet is a knock that counts, and say whose
    /// it is. `clock` is the time in seconds since 1970.
    fn take(
        &mut self,
        packet: &[u8],
        source: IpAddr,
        now: Instant,
        clock: u64,
    ) -> Result<String, &'static str> {
        const MALFORMED: &str = "malformed";
        if packet.len() > MAX_PACKET {
            return Err(MALFORMED);
        }
        let text = std::str::from_utf8(packet).map_err(|_| MALFORMED)?;
        let end = text.find('\n').ok_or(MALFORMED)? + 1;
        let (line, signature) = text.split_at(end);
        let words = line.trim_end_matches('\n').split(' ').collect::<Vec<_>>();
        let [name, version, time, random] = words[..] else {
            return Err(MALFORMED);
        };
        let is_random = random.len() == 32
            && random
                .bytes()
                .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f'));
        if [name, version] != FIRST_WORDS || !is_random {
            return Err(MALFORMED);
        }
        let time = time.parse::<u64>().map_err(|_| MALFORMED)?;
        if clock.abs_diff(time) > MAX_SKEW {
            return Err("its time is not ours");
        }
        // What was used before a restart is not known any more.
        let running = now.saturating_duration_since(self.started).as_secs();
        if clock.saturating_sub(time) > running + 1 {
            return Err("older than this service");
        }
        self.used.retain(|_, end| *end >= clock);
        if self.used.contains_key(random) {
            return Err("used before");
        }
        let signature = SshSig::from_pem(signature).map_err(|_| MALFORMED)?;
        if matches!(signature.algorithm(), Algorithm::Rsa { hash: None }) {
            return Err("signed with SHA-1");
        }
        let key = self
            .keys
            .iter()
            .find(|key| key.key_data() == signature.public_key())
            .ok_or("unknown key")?;
        if now.saturating_duration_since(self.checks.0) >= Duration::from_secs(1) {
            self.checks = (now, 0);
        }
        if self.checks.1 >= MAX_CHECKS {
            return Err("too many at once");
        }
        self.checks.1 += 1;
        key.verify(NAMESPACE, line.as_bytes(), &signature)
            .map_err(|_| "wrong signature")?;
        let key = key.fingerprint(HashAlg::Sha256).to_string();

        let source = source.to_canonical();
        self.open.retain(|_, end| *end > now);
        let is_full = self.open.len() >= MAX_OPEN && !self.open.contains_key(&source);
        if is_full || self.used.len() >= MAX_REMEMBERED {
            return Err("too many are open");
        }
        self.used.insert(random.to_string(), time + MAX_SKEW);
        self.open.insert(source, now + self.open_time);
        Ok(key)
    }

    /// The open addresses, in order.
    fn sources(&mut self, now: Instant) -> Vec<IpAddr> {
        self.open.retain(|_, end| *end > now);
        let mut sources = self.open.keys().copied().collect::<Vec<_>>();
        sources.sort_unstable();
        sources
    }
}

/// The guard with its UDP socket, and what the kernel was told.
pub struct Door {
    socket: UdpSocket,
    guard: Guard,
    in_force: Vec<IpAddr>,
}

impl Door {
    /// Close the port. This has to happen before the sandbox, which allows no new socket.
    pub async fn close(guard: Guard, listener: &TcpListener, port: u16) -> Result<Self> {
        let address = listener.local_addr()?.ip();
        let socket = UdpSocket::bind((address, port))
            .await
            .with_context(|| format!("cannot listen for knocks at UDP {address} port {port}"))?;
        if let Err(err) = limit(listener, &[]) {
            warn!(
                "event=knock_filter result=failure error={err} message=\"connections without a knock are closed at once, but the port can be seen\""
            );
        }
        Ok(Self {
            socket,
            guard,
            in_force: Vec::new(),
        })
    }

    pub fn is_open(&self, source: IpAddr) -> bool {
        self.guard.is_open(source, Instant::now())
    }

    /// Wait for a packet, or until an address is no longer open, and put that in force.
    /// Nothing gets lost if the caller stops waiting.
    pub async fn turn(&mut self, listener: &TcpListener) -> Option<Knock> {
        let mut packet = [0; MAX_PACKET + 1];
        let next_end = self.guard.open.values().min().copied();
        let ended = async {
            match next_end {
                Some(end) => tokio::time::sleep_until(end.into()).await,
                None => std::future::pending().await,
            }
        };
        let received = tokio::select! {
            () = ended => None,
            received = self.socket.recv_from(&mut packet) => Some(received),
        };
        let knock = match received {
            None => None,
            Some(Err(err)) => {
                // Not a busy loop, if it stays that way.
                tokio::time::sleep(Duration::from_millis(100)).await;
                Some(Knock::Failed(err))
            }
            Some(Ok((length, from))) => {
                let source = from.ip().to_canonical();
                // A stranger's packet must not end the service, whatever is in it.
                let taken = catch_unwind(AssertUnwindSafe(|| {
                    self.guard
                        .take(&packet[..length], source, Instant::now(), clock())
                }));
                Some(match taken.unwrap_or(Err("it made the check fail")) {
                    Ok(key) => Knock::Opened { source, key },
                    Err(reason) => Knock::Refused { source, reason },
                })
            }
        };
        let sources = self.guard.sources(Instant::now());
        if sources != self.in_force {
            match limit(listener, &sources) {
                Ok(()) => self.in_force = sources,
                Err(err) => error!("event=knock_filter result=failure error={err}"),
            }
        }
        knock
    }
}

fn clock() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |time| time.as_secs())
}

#[cfg(not(target_os = "linux"))]
fn limit(_listener: &TcpListener, _sources: &[IpAddr]) -> io::Result<()> {
    Err(io::ErrorKind::Unsupported.into())
}

/// Let the kernel drop what others than these send to the listening socket.
#[cfg(target_os = "linux")]
fn limit(listener: &TcpListener, sources: &[IpAddr]) -> io::Result<()> {
    let filter = filter(sources)
        .into_iter()
        .map(|(code, yes, no, value)| socket2::SockFilter::new(code, yes, no, value))
        .collect::<Vec<_>>();
    socket2::SockRef::from(listener).attach_filter(&filter)
}

/// Classic BPF: an operation, how many to skip if it is true and if not, and a value.
#[cfg(target_os = "linux")]
type Operation = (u16, u8, u8, u32);

#[cfg(target_os = "linux")]
mod operation {
    pub const LOAD_WORD: u16 = 0x20;
    pub const LOAD_BYTE: u16 = 0x30;
    pub const SHIFT_RIGHT: u16 = 0x74;
    pub const IS_EQUAL: u16 = 0x15;
    pub const SKIP: u16 = 0x05;
    pub const RETURN: u16 = 0x06;
    /// `SKF_NET_OFF`: offsets from here on are in the IP header. A filter of a TCP socket
    /// begins at the TCP header.
    pub const IP_HEADER: u32 = 0xfff0_0000;
}

#[cfg(target_os = "linux")]
fn filter(sources: &[IpAddr]) -> Vec<Operation> {
    use operation::*;
    const DROP: Operation = (RETURN, 0, 0, 0);
    const PASS: Operation = (RETURN, 0, 0, u32::MAX);

    // The source address is at 12 in an IPv4 header, and at 8 in an IPv6 header.
    let mut v4 = vec![(LOAD_WORD, 0, 0, IP_HEADER + 12)];
    let mut v6 = Vec::new();
    for source in sources {
        match source {
            IpAddr::V4(address) => {
                v4.extend([(IS_EQUAL, 0, 1, u32::from(*address)), PASS]);
            }
            IpAddr::V6(address) => {
                let address = u128::from(*address);
                for word in 0..4_u8 {
                    let offset = 8 + 4 * u32::from(word);
                    let value = (address >> (96 - 32 * u32::from(word))) as u32;
                    v6.push((LOAD_WORD, 0, 0, IP_HEADER + offset));
                    // If it differs, go on behind the PASS of this address.
                    v6.push((IS_EQUAL, 0, 7 - 2 * word, value));
                }
                v6.push(PASS);
            }
        }
    }
    v4.push(DROP);
    v6.push(DROP);
    let mut all = vec![
        (LOAD_BYTE, 0, 0, IP_HEADER),
        (SHIFT_RIGHT, 0, 0, 4),
        (IS_EQUAL, 1, 0, 4),
        (SKIP, 0, 0, v4.len() as u32),
    ];
    all.append(&mut v4);
    all.append(&mut v6);
    all
}

#[cfg(test)]
mod tests {
    use super::*;
    use getrandom::rand_core::UnwrapErr;
    use russh::keys::PrivateKey;
    use russh::keys::ssh_key::LineEnding;

    const NOW: u64 = 1_800_000_000;
    const RANDOM: &str = "00112233445566778899aabbccddeeff";

    fn new_key() -> PrivateKey {
        PrivateKey::random(&mut UnwrapErr(getrandom::SysRng), Algorithm::Ed25519).unwrap()
    }

    fn signed(key: &PrivateKey, namespace: &str, line: &str) -> String {
        let signature = SshSig::sign(key, namespace, HashAlg::Sha512, line.as_bytes()).unwrap();
        format!("{line}{}", signature.to_pem(LineEnding::LF).unwrap())
    }

    fn knock(key: &PrivateKey, time: u64, random: &str) -> String {
        signed(
            key,
            NAMESPACE,
            &format!("stormssh-knock 1 {time} {random}\n"),
        )
    }

    /// One that has been there for an hour.
    fn guard(key: &PrivateKey) -> (Guard, Instant) {
        let text = format!("# ours\n\n{}\n", key.public_key().to_openssh().unwrap());
        let guard = Guard::new(&text, 1024, Duration::from_secs(60)).unwrap();
        let now = guard.started + Duration::from_secs(3600);
        (guard, now)
    }

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn a_knock_opens_the_port_for_its_address_and_a_minute() {
        let key = new_key();
        let (mut guard, now) = guard(&key);
        let (own, other) = (address("192.0.2.1"), address("192.0.2.2"));
        assert!(!guard.is_open(own, now));
        let packet = knock(&key, NOW, RANDOM);
        // As it comes over an IPv6 socket.
        let mapped = address("::ffff:192.0.2.1");
        let by = guard.take(packet.as_bytes(), mapped, now, NOW).unwrap();
        assert_eq!(
            by,
            key.public_key().fingerprint(HashAlg::Sha256).to_string()
        );
        assert!(guard.is_open(own, now) && guard.is_open(mapped, now));
        assert!(!guard.is_open(other, now));
        assert!(guard.is_open(own, now + Duration::from_secs(59)));
        assert!(!guard.is_open(own, now + Duration::from_secs(60)));

        // Somebody who saw it cannot use it, not even after the minute.
        for later in [0, 61, 119] {
            let now = now + Duration::from_secs(later);
            let again = guard.take(packet.as_bytes(), other, now, NOW + later);
            assert_eq!(again.unwrap_err(), "used before");
        }
        let late = guard.take(packet.as_bytes(), other, now, NOW + 121);
        assert_eq!(late.unwrap_err(), "its time is not ours");
        assert!(guard.sources(now + Duration::from_secs(60)).is_empty());
    }

    #[test]
    fn what_is_no_knock_of_a_known_key_opens_nothing() {
        let key = new_key();
        let (mut guard, now) = guard(&key);
        let source = address("192.0.2.1");
        let good = knock(&key, NOW, RANDOM);
        let line = format!("stormssh-knock 1 {NOW} {RANDOM}\n");
        let long = good.clone() + &" ".repeat(MAX_PACKET);
        let cases: &[(&str, &str)] = &[
            ("", "malformed"),
            ("\n", "malformed"),
            (&line, "malformed"),
            (&long, "malformed"),
            (&good[..good.len() / 2], "malformed"),
            (&good.replace("knock 1", "knock 2"), "malformed"),
            (&good.replace(RANDOM, "0011"), "malformed"),
            (&good.replace("aabbcc", "AABBCC"), "malformed"),
            (&good.replacen(' ', "  ", 1), "malformed"),
            (&good.replace("001122", "001123"), "wrong signature"),
            (&signed(&key, "file", &line), "wrong signature"),
            (&knock(&new_key(), NOW, RANDOM), "unknown key"),
            (&knock(&key, NOW - 121, RANDOM), "its time is not ours"),
            (&knock(&key, NOW + 121, RANDOM), "its time is not ours"),
        ];
        for (packet, reason) in cases {
            let taken = guard.take(packet.as_bytes(), source, now, NOW);
            assert_eq!(taken.unwrap_err(), *reason, "{packet}");
        }
        assert!(guard.take(&[0xff; 80], source, now, NOW).is_err());
        assert!(guard.sources(now).is_empty());
        // None of these has used it up.
        assert!(guard.take(good.as_bytes(), source, now, NOW).is_ok());
    }

    #[test]
    fn a_knock_from_before_the_start_does_not_count() {
        let key = new_key();
        let (mut guard, _) = guard(&key);
        let source = address("192.0.2.1");
        let now = guard.started + Duration::from_secs(10);
        let old = knock(&key, NOW - 12, RANDOM);
        let taken = guard.take(old.as_bytes(), source, now, NOW);
        assert_eq!(taken.unwrap_err(), "older than this service");
        let new = knock(&key, NOW - 10, RANDOM);
        assert!(guard.take(new.as_bytes(), source, now, NOW).is_ok());
    }

    #[test]
    fn the_work_and_the_memory_have_limits() {
        let key = new_key();
        let (mut guard, now) = guard(&key);
        let mut take = |number: u32, now: Instant| {
            let packet = knock(&key, NOW, &format!("{number:032x}"));
            let source = IpAddr::from((0x0a00_0000 + number).to_be_bytes());
            guard.take(packet.as_bytes(), source, now, NOW).map(|_| ())
        };
        for number in 0..MAX_CHECKS {
            take(number, now).unwrap();
        }
        assert_eq!(take(MAX_CHECKS, now).unwrap_err(), "too many at once");
        let now = now + Duration::from_secs(1);
        for number in MAX_CHECKS..MAX_OPEN as u32 {
            take(number, now).unwrap();
        }
        assert_eq!(take(500, now).unwrap_err(), "too many are open");
        // The first ones are over, and there is room again.
        take(500, now + Duration::from_secs(59)).unwrap();
    }

    #[test]
    fn a_file_without_a_key_is_refused() {
        let read = |text: &str| Guard::new(text, 1024, Duration::from_secs(60));
        for bad in ["", "# none\n", "ssh-ed25519\n"] {
            assert!(read(bad).is_err(), "{bad}");
        }
        let key = new_key().public_key().to_openssh().unwrap();
        assert!(read(&key).is_ok());
        assert!(read(&format!("{key}\nno-pty {key}\n")).is_err());
        let missing = Guard::read(Path::new("/missing"), 1024, Duration::from_secs(60));
        assert!(format!("{:#}", missing.err().unwrap()).contains("/missing"));
    }

    /// What the kernel does with a filter and an IP header.
    #[cfg(target_os = "linux")]
    fn passes(filter: &[Operation], header: &[u8]) -> bool {
        use operation::*;
        let (mut at, mut value) = (0, 0_u32);
        loop {
            let (code, yes, no, operand) = filter[at];
            at += 1;
            let offset = operand.wrapping_sub(IP_HEADER) as usize;
            match code {
                LOAD_BYTE => value = header[offset].into(),
                LOAD_WORD => {
                    let bytes = header[offset..offset + 4].try_into().unwrap();
                    value = u32::from_be_bytes(bytes);
                }
                SHIFT_RIGHT => value >>= operand,
                IS_EQUAL if value == operand => at += usize::from(yes),
                IS_EQUAL => at += usize::from(no),
                SKIP => at += operand as usize,
                RETURN => return operand != 0,
                _ => panic!("unknown operation {code}"),
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn header(source: IpAddr) -> Vec<u8> {
        match source {
            IpAddr::V4(address) => {
                let mut header = vec![0; 20];
                header[0] = 0x45;
                header[12..16].copy_from_slice(&address.octets());
                header
            }
            IpAddr::V6(address) => {
                let mut header = vec![0; 40];
                header[0] = 0x60;
                header[8..24].copy_from_slice(&address.octets());
                header
            }
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_filter_passes_the_open_addresses_only() {
        let open = ["192.0.2.1", "192.0.2.9", "2001:db8::1", "2001:db8:1::1"].map(address);
        let closed = [
            "192.0.2.2",
            "0.0.0.0",
            "2001:db8::2",
            "2001:db8:1::2",
            "2001:db8::1:0:0:1",
            "::1",
            "::",
        ]
        .map(address);
        let (none, some) = (filter(&[]), filter(&open));
        for source in open {
            assert!(passes(&some, &header(source)), "{source}");
            assert!(!passes(&none, &header(source)), "{source}");
        }
        for source in closed {
            assert!(!passes(&some, &header(source)), "{source}");
        }
        let many = (0..MAX_OPEN as u128)
            .map(|number| IpAddr::from(number.to_be_bytes()))
            .collect::<Vec<_>>();
        // BPF_MAXINSNS
        assert!(filter(&many).len() <= 4096);
        assert!(passes(&filter(&many), &header(many[MAX_OPEN - 1])));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn the_kernel_drops_what_the_filter_does_not_pass() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::TcpStream;
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let place = listener.local_addr().unwrap();
        let connect =
            || tokio::time::timeout(Duration::from_millis(500), TcpStream::connect(place));
        // That takes CAP_NET_ADMIN. deploy/build-narrowd.sh in stormshell-admin runs this
        // test with it.
        match limit(&listener, &[address("127.0.0.2")]) {
            Err(err)
                if err.kind() == io::ErrorKind::PermissionDenied
                    && std::env::var_os("NEEDS_NET_ADMIN").is_none() =>
            {
                return eprintln!("not tested: {err}");
            }
            result => result.unwrap(),
        }
        // No answer at all, and no refusal.
        assert!(connect().await.is_err());
        limit(&listener, &[address("127.0.0.1"), address("127.0.0.2")]).unwrap();
        let mut client = connect().await.unwrap().unwrap();
        let (mut server, _) = listener.accept().await.unwrap();
        // What is connected goes on.
        limit(&listener, &[]).unwrap();
        client.write_all(b"to").await.unwrap();
        let mut data = [0; 2];
        server.read_exact(&mut data).await.unwrap();
        server.write_all(&data).await.unwrap();
        client.read_exact(&mut data).await.unwrap();
        assert_eq!(&data, b"to");
        assert!(connect().await.is_err());
        // The largest filter fits.
        let many = (0..MAX_OPEN as u128)
            .map(|number| IpAddr::from(number.to_be_bytes()))
            .collect::<Vec<_>>();
        limit(&listener, &many).unwrap();
    }
}
