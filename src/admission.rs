use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail};

use crate::config::AppConfig;

const PEER_SWEEP_INTERVAL: Duration = Duration::from_secs(60);
/// A source without a new failure for this long loses one step of its penalty.
const PENALTY_DECAY: Duration = Duration::from_secs(10 * 60);
/// Sources that are remembered at the same time.
const MAX_SOURCES: usize = 16_384;

/// An address block such as `192.0.2.0/24`, or a single address.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct Network {
    address: IpAddr,
    prefix: u8,
}

impl Network {
    /// The block of this size that the address is in. An IPv4 address that came
    /// over an IPv6 socket is an IPv4 address.
    fn of(address: IpAddr, prefix_v4: u8, prefix_v6: u8) -> Self {
        match address.to_canonical() {
            IpAddr::V4(ip) => {
                let mask = u32::MAX.checked_shl(32 - u32::from(prefix_v4)).unwrap_or(0);
                Self {
                    address: Ipv4Addr::from(u32::from(ip) & mask).into(),
                    prefix: prefix_v4,
                }
            }
            IpAddr::V6(ip) => {
                let mask = u128::MAX
                    .checked_shl(128 - u32::from(prefix_v6))
                    .unwrap_or(0);
                Self {
                    address: Ipv6Addr::from(u128::from(ip) & mask).into(),
                    prefix: prefix_v6,
                }
            }
        }
    }

    pub fn contains(&self, address: IpAddr) -> bool {
        let address = address.to_canonical();
        address.is_ipv4() == self.address.is_ipv4()
            && Self::of(address, self.prefix.min(32), self.prefix).address == self.address
    }
}

impl FromStr for Network {
    type Err = anyhow::Error;

    fn from_str(text: &str) -> anyhow::Result<Self> {
        let (address, prefix) = match text.split_once('/') {
            Some((address, prefix)) => (address, Some(prefix)),
            None => (text, None),
        };
        let address: IpAddr = address
            .parse()
            .with_context(|| format!("{text} is no address or network"))?;
        let longest = if address.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            Some(prefix) => prefix
                .parse()
                .with_context(|| format!("invalid prefix length in {text}"))?,
            None => longest,
        };
        if prefix > longest {
            bail!("invalid prefix length in {text}");
        }
        let network = Self::of(address, prefix, prefix);
        if network.address != address {
            bail!("{text} has bits set behind the prefix");
        }
        Ok(network)
    }
}

impl fmt::Display for Network {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.address, self.prefix)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PenaltyReason {
    AuthenticationFailed,
    GraceExceeded,
    ProtocolError,
}

impl fmt::Display for PenaltyReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticationFailed => "authfail",
            Self::GraceExceeded => "grace-exceeded",
            Self::ProtocolError => "crash",
        })
    }
}

/// How long a source is refused after a connection that did not log in. The time
/// doubles with each one, and a login ends it.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PenaltyPolicy {
    pub enabled: bool,
    pub authentication_failed: Duration,
    pub grace_exceeded: Duration,
    pub protocol_error: Duration,
    pub max: Duration,
    pub exempt: Vec<Network>,
}

impl Default for PenaltyPolicy {
    fn default() -> Self {
        Self {
            enabled: true,
            authentication_failed: Duration::from_secs(5),
            grace_exceeded: Duration::from_secs(10),
            protocol_error: Duration::from_secs(10),
            max: Duration::from_secs(60 * 60),
            exempt: Vec::new(),
        }
    }
}

impl PenaltyPolicy {
    fn duration(&self, reason: PenaltyReason, failures: u32) -> Duration {
        let first = match reason {
            PenaltyReason::AuthenticationFailed => self.authentication_failed,
            PenaltyReason::GraceExceeded => self.grace_exceeded,
            PenaltyReason::ProtocolError => self.protocol_error,
        };
        2_u32
            .checked_pow(failures.saturating_sub(1))
            .and_then(|factor| first.checked_mul(factor))
            .unwrap_or(self.max)
            .min(self.max)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Penalty {
    pub source: Network,
    pub duration: Duration,
    /// Failed connections that count at the moment.
    pub failures: u32,
}

#[derive(Clone, Debug)]
pub struct AdmissionConfig {
    pub max_unauth_connections_global: usize,
    /// From this many on, new connections are refused at random, first with
    /// `startups_rate` percent and with all at the global limit.
    pub startups_begin: usize,
    pub startups_rate: u8,
    pub max_unauth_connections_per_ip: usize,
    pub max_unauth_connections_per_subnet: usize,
    pub new_connections_per_minute_per_ip: usize,
    pub new_connections_burst_per_ip: usize,
    pub source_prefix_v4: u8,
    pub source_prefix_v6: u8,
    pub penalties: PenaltyPolicy,
}

impl AdmissionConfig {
    pub fn from_app_config(config: &AppConfig) -> Self {
        Self {
            max_unauth_connections_global: config.max_unauth_connections_global,
            max_unauth_connections_per_ip: config.max_unauth_connections_per_ip,
            max_unauth_connections_per_subnet: config.max_unauth_connections_per_subnet,
            new_connections_per_minute_per_ip: config.new_connections_per_minute_per_ip,
            new_connections_burst_per_ip: config.new_connections_burst_per_ip,
            startups_begin: config.startups_begin,
            startups_rate: config.startups_rate,
            source_prefix_v4: config.source_prefix_v4,
            source_prefix_v6: config.source_prefix_v6,
            penalties: config.penalties.clone(),
        }
    }
}

#[derive(Clone, Debug)]
pub struct AdmissionController {
    inner: Arc<Mutex<AdmissionState>>,
}

impl AdmissionController {
    pub fn new(config: AdmissionConfig) -> Self {
        Self {
            inner: Arc::new(Mutex::new(AdmissionState::new(config))),
        }
    }

    pub fn try_acquire(&self, peer_ip: IpAddr) -> Result<AdmissionGuard, RejectReason> {
        self.try_acquire_at(peer_ip, Instant::now())
    }

    pub fn try_acquire_at(
        &self,
        peer_ip: IpAddr,
        now: Instant,
    ) -> Result<AdmissionGuard, RejectReason> {
        let peer_ip = peer_ip.to_canonical();
        let subnet = subnet_key(peer_ip);
        let mut state = self.inner.lock().expect("admission lock poisoned");
        state.try_acquire(peer_ip, subnet, now)?;
        drop(state);

        Ok(AdmissionGuard {
            controller: self.clone(),
            peer_ip,
            subnet,
            released: false,
        })
    }

    /// Refuse the source for a while. `None` if it is exempt.
    pub fn penalise(&self, peer_ip: IpAddr, reason: PenaltyReason) -> Option<Penalty> {
        self.penalise_at(peer_ip, reason, Instant::now())
    }

    pub fn penalise_at(
        &self,
        peer_ip: IpAddr,
        reason: PenaltyReason,
        now: Instant,
    ) -> Option<Penalty> {
        let mut state = self.inner.lock().expect("admission lock poisoned");
        state.penalise(peer_ip, reason, now)
    }

    fn forgive(&self, peer_ip: IpAddr) {
        let mut state = self.inner.lock().expect("admission lock poisoned");
        let source = state.source(peer_ip);
        if let Some(peer) = state.per_peer.get_mut(&source) {
            peer.penalty = None;
        }
    }

    fn release(&self, peer_ip: IpAddr, subnet: SubnetKey) {
        let mut state = self.inner.lock().expect("admission lock poisoned");
        state.release(peer_ip, subnet, Instant::now());
    }
}

#[derive(Debug)]
pub struct AdmissionGuard {
    controller: AdmissionController,
    peer_ip: IpAddr,
    subnet: SubnetKey,
    released: bool,
}

impl AdmissionGuard {
    pub fn mark_authenticated(mut self) {
        self.controller.forgive(self.peer_ip);
        self.release();
    }

    fn release(&mut self) {
        if self.released {
            return;
        }

        self.controller.release(self.peer_ip, self.subnet);
        self.released = true;
    }
}

impl Drop for AdmissionGuard {
    fn drop(&mut self) {
        self.release();
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RejectReason {
    TooManyUnauthenticatedConnections,
    TooManyUnauthenticatedConnectionsForIp,
    TooManyUnauthenticatedConnectionsForSubnet,
    ConnectionRateLimited,
    Penalised,
}

impl fmt::Display for RejectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::TooManyUnauthenticatedConnections => {
                "global unauthenticated connection limit reached"
            }
            Self::TooManyUnauthenticatedConnectionsForIp => {
                "per-IP unauthenticated connection limit reached"
            }
            Self::TooManyUnauthenticatedConnectionsForSubnet => {
                "per-subnet unauthenticated connection limit reached"
            }
            Self::ConnectionRateLimited => "connection rate limited",
            Self::Penalised => "source refused for a while after failed connections",
        };
        f.write_str(label)
    }
}

impl RejectReason {
    pub fn category(self) -> &'static str {
        match self {
            Self::TooManyUnauthenticatedConnections => "admission-global-limit",
            Self::TooManyUnauthenticatedConnectionsForIp => "admission-per-ip-limit",
            Self::TooManyUnauthenticatedConnectionsForSubnet => "admission-per-subnet-limit",
            Self::ConnectionRateLimited => "admission-rate-limit",
            Self::Penalised => "admission-penalty",
        }
    }
}

#[derive(Debug)]
struct AdmissionState {
    config: AdmissionConfig,
    unauthenticated_connections: usize,
    per_subnet: HashMap<SubnetKey, usize>,
    per_peer: HashMap<Network, PeerState>,
    last_peer_sweep: Instant,
}

impl AdmissionState {
    fn new(config: AdmissionConfig) -> Self {
        Self {
            config,
            unauthenticated_connections: 0,
            per_subnet: HashMap::new(),
            per_peer: HashMap::new(),
            last_peer_sweep: Instant::now(),
        }
    }

    fn source(&self, peer_ip: IpAddr) -> Network {
        Network::of(
            peer_ip,
            self.config.source_prefix_v4,
            self.config.source_prefix_v6,
        )
    }

    /// How many of 100 new connections are refused at the present load.
    fn refused_percent(&self) -> usize {
        let (begin, full) = (
            self.config.startups_begin,
            self.config.max_unauth_connections_global,
        );
        let present = self.unauthenticated_connections;
        if present >= full {
            return 100;
        }
        if present < begin {
            return 0;
        }
        let rate = usize::from(self.config.startups_rate);
        rate + 100_usize.saturating_sub(rate) * (present - begin) / (full - begin)
    }

    fn try_acquire(
        &mut self,
        peer_ip: IpAddr,
        subnet: SubnetKey,
        now: Instant,
    ) -> Result<(), RejectReason> {
        let source = self.source(peer_ip);
        self.maybe_cleanup_peers(now);
        self.cleanup_peer(source, now);
        let peer = self.per_peer.get(&source);

        if peer.is_some_and(|peer| peer.penalty.is_some_and(|penalty| penalty.until > now)) {
            return Err(RejectReason::Penalised);
        }

        match self.refused_percent() {
            0 => {}
            percent if percent < 100 && random_percent() >= percent => {}
            _ => return Err(RejectReason::TooManyUnauthenticatedConnections),
        }

        if peer.is_some_and(|peer| {
            peer.unauthenticated_connections >= self.config.max_unauth_connections_per_ip
        }) {
            return Err(RejectReason::TooManyUnauthenticatedConnectionsForIp);
        }

        let subnet_connections = self.per_subnet.get(&subnet).copied().unwrap_or_default();
        if subnet_connections >= self.config.max_unauth_connections_per_subnet {
            return Err(RejectReason::TooManyUnauthenticatedConnectionsForSubnet);
        }

        self.make_room(source);
        let peer = self
            .per_peer
            .entry(source)
            .or_insert_with(|| PeerState::new(self.config.new_connections_burst_per_ip, now));

        if !peer.connection_bucket.try_consume(
            self.config.new_connections_per_minute_per_ip,
            self.config.new_connections_burst_per_ip,
            now,
        ) {
            return Err(RejectReason::ConnectionRateLimited);
        }

        self.unauthenticated_connections += 1;
        peer.unauthenticated_connections += 1;
        *self.per_subnet.entry(subnet).or_default() += 1;
        Ok(())
    }

    fn penalise(
        &mut self,
        peer_ip: IpAddr,
        reason: PenaltyReason,
        now: Instant,
    ) -> Option<Penalty> {
        let policy = &self.config.penalties;
        if !policy.enabled
            || policy
                .exempt
                .iter()
                .any(|network| network.contains(peer_ip))
        {
            return None;
        }
        let source = self.source(peer_ip);
        self.maybe_cleanup_peers(now);
        self.cleanup_peer(source, now);
        self.make_room(source);
        let peer = self
            .per_peer
            .entry(source)
            .or_insert_with(|| PeerState::new(self.config.new_connections_burst_per_ip, now));
        let failures = peer
            .penalty
            .map_or(0, |penalty| penalty.failures)
            .saturating_add(1);
        let duration = self.config.penalties.duration(reason, failures);
        let earlier = peer.penalty.map_or(now, |penalty| penalty.until);
        let until = earlier.max(now + duration);
        peer.penalty = Some(ActivePenalty {
            until,
            quiet_since: until,
            failures,
        });
        Some(Penalty {
            source,
            duration,
            failures,
        })
    }

    /// Keep the table bounded: under a flood the sources whose penalty ends first
    /// are forgotten, a part of the table at a time.
    fn make_room(&mut self, source: Network) {
        if self.per_peer.len() < MAX_SOURCES || self.per_peer.contains_key(&source) {
            return;
        }
        let mut idle = self
            .per_peer
            .iter()
            .filter(|(_, peer)| peer.unauthenticated_connections == 0)
            .map(|(source, peer)| (peer.penalty.map(|penalty| penalty.until), *source))
            .collect::<Vec<_>>();
        let count = (MAX_SOURCES / 16).min(idle.len());
        if count > 0 && count < idle.len() {
            idle.select_nth_unstable_by_key(count, |(until, _)| *until);
        }
        for (_, source) in &idle[..count] {
            self.per_peer.remove(source);
        }
    }

    fn release(&mut self, peer_ip: IpAddr, subnet: SubnetKey, now: Instant) {
        let source = self.source(peer_ip);
        self.maybe_cleanup_peers(now);
        if self.unauthenticated_connections > 0 {
            self.unauthenticated_connections -= 1;
        }

        if let Some(count) = self.per_subnet.get_mut(&subnet) {
            if *count > 1 {
                *count -= 1;
            } else {
                self.per_subnet.remove(&subnet);
            }
        }

        if let Some(peer) = self.per_peer.get_mut(&source)
            && peer.unauthenticated_connections > 0
        {
            peer.unauthenticated_connections -= 1;
        }

        self.cleanup_peer(source, now);
    }

    fn maybe_cleanup_peers(&mut self, now: Instant) {
        if now.saturating_duration_since(self.last_peer_sweep) < PEER_SWEEP_INTERVAL {
            return;
        }

        let limit_per_minute = self.config.new_connections_per_minute_per_ip;
        let burst_limit = self.config.new_connections_burst_per_ip;
        self.per_peer.retain(|_, peer| {
            peer.decay(now);
            peer.connection_bucket
                .refill(limit_per_minute, burst_limit, now);
            !peer.can_be_removed(burst_limit)
        });
        self.last_peer_sweep = now;
    }

    fn cleanup_peer(&mut self, source: Network, now: Instant) {
        let Some(peer) = self.per_peer.get_mut(&source) else {
            return;
        };

        peer.decay(now);
        peer.connection_bucket.refill(
            self.config.new_connections_per_minute_per_ip,
            self.config.new_connections_burst_per_ip,
            now,
        );

        if peer.can_be_removed(self.config.new_connections_burst_per_ip) {
            self.per_peer.remove(&source);
        }
    }
}

/// A number below 100. Without random numbers the connection is refused.
fn random_percent() -> usize {
    let mut byte = [0_u8; 8];
    match getrandom::fill(&mut byte) {
        Ok(()) => (u64::from_ne_bytes(byte) % 100) as usize,
        Err(_) => 0,
    }
}

#[derive(Clone, Copy, Debug)]
struct ActivePenalty {
    until: Instant,
    /// From when the time without a failure counts.
    quiet_since: Instant,
    failures: u32,
}

#[derive(Debug)]
struct PeerState {
    unauthenticated_connections: usize,
    penalty: Option<ActivePenalty>,
    connection_bucket: TokenBucket,
}

impl PeerState {
    fn new(burst_limit: usize, now: Instant) -> Self {
        Self {
            unauthenticated_connections: 0,
            penalty: None,
            connection_bucket: TokenBucket::new(burst_limit, now),
        }
    }

    fn decay(&mut self, now: Instant) {
        let Some(penalty) = &mut self.penalty else {
            return;
        };
        let quiet = now.saturating_duration_since(penalty.quiet_since);
        let steps = (quiet.as_secs() / PENALTY_DECAY.as_secs()).min(u64::from(penalty.failures));
        penalty.failures -= steps as u32;
        penalty.quiet_since += PENALTY_DECAY * steps as u32;
        if penalty.failures == 0 {
            self.penalty = None;
        }
    }

    /// Forgetting a peer refills its bucket, so its connections must have been
    /// paid back first.
    fn can_be_removed(&self, burst_limit: usize) -> bool {
        self.unauthenticated_connections == 0
            && self.penalty.is_none()
            && self.connection_bucket.tokens >= burst_limit as f64
    }
}

#[derive(Debug)]
struct TokenBucket {
    tokens: f64,
    last_refill: Instant,
}

impl TokenBucket {
    fn new(burst_limit: usize, now: Instant) -> Self {
        Self {
            tokens: burst_limit as f64,
            last_refill: now,
        }
    }

    fn try_consume(&mut self, limit_per_minute: usize, burst_limit: usize, now: Instant) -> bool {
        self.refill(limit_per_minute, burst_limit, now);

        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }

    fn refill(&mut self, limit_per_minute: usize, burst_limit: usize, now: Instant) {
        let refill_rate_per_second = limit_per_minute as f64 / 60.0;
        let elapsed = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64();
        self.tokens = (self.tokens + elapsed * refill_rate_per_second).min(burst_limit as f64);
        self.last_refill = now;
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
struct SubnetKey {
    addr: IpAddr,
    prefix_len: u8,
}

fn subnet_key(peer_ip: IpAddr) -> SubnetKey {
    match peer_ip {
        IpAddr::V4(ip) => {
            let octets = ip.octets();
            SubnetKey {
                addr: IpAddr::V4(Ipv4Addr::new(octets[0], octets[1], octets[2], 0)),
                prefix_len: 24,
            }
        }
        IpAddr::V6(ip) => {
            let segments = ip.segments();
            SubnetKey {
                addr: IpAddr::V6(Ipv6Addr::new(
                    segments[0],
                    segments[1],
                    segments[2],
                    segments[3],
                    0,
                    0,
                    0,
                    0,
                )),
                prefix_len: 64,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_config() -> AdmissionConfig {
        AdmissionConfig {
            max_unauth_connections_global: 4,
            max_unauth_connections_per_ip: 2,
            max_unauth_connections_per_subnet: 3,
            new_connections_per_minute_per_ip: 12,
            new_connections_burst_per_ip: 2,
            startups_begin: 4,
            startups_rate: 100,
            source_prefix_v4: 32,
            source_prefix_v6: 64,
            penalties: PenaltyPolicy::default(),
        }
    }

    #[test]
    fn enforces_per_ip_limit_until_guard_released() {
        let controller = AdmissionController::new(test_config());
        let now = Instant::now();
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));

        let guard1 = controller.try_acquire_at(peer, now).unwrap();
        let guard2 = controller
            .try_acquire_at(peer, now + Duration::from_millis(1))
            .unwrap();
        let reject = controller
            .try_acquire_at(peer, now + Duration::from_secs(10))
            .unwrap_err();

        assert_eq!(reject, RejectReason::TooManyUnauthenticatedConnectionsForIp);

        drop(guard1);
        controller
            .try_acquire_at(peer, now + Duration::from_secs(5))
            .unwrap();
        drop(guard2);
    }

    #[test]
    fn enforces_rate_limit_and_refills_over_time() {
        let mut config = test_config();
        config.max_unauth_connections_global = 8;
        config.max_unauth_connections_per_ip = 8;
        config.max_unauth_connections_per_subnet = 8;

        let controller = AdmissionController::new(config);
        let now = Instant::now();
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 5));

        let first = controller.try_acquire_at(peer, now).unwrap();
        let second = controller
            .try_acquire_at(peer, now + Duration::from_millis(1))
            .unwrap();
        let reject = controller
            .try_acquire_at(peer, now + Duration::from_millis(2))
            .unwrap_err();

        assert_eq!(reject, RejectReason::ConnectionRateLimited);

        drop(first);
        drop(second);

        controller
            .try_acquire_at(peer, now + Duration::from_secs(10))
            .unwrap();
    }

    #[test]
    fn sequential_connections_stay_rate_limited() {
        let mut config = test_config();
        config.new_connections_burst_per_ip = 2;
        config.new_connections_per_minute_per_ip = 6;
        let controller = AdmissionController::new(config);
        let now = Instant::now();
        let peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 7));

        // Each connection closes before the next one opens.
        drop(controller.try_acquire_at(peer, now).unwrap());
        drop(controller.try_acquire_at(peer, now).unwrap());
        assert_eq!(
            controller.try_acquire_at(peer, now).unwrap_err(),
            RejectReason::ConnectionRateLimited
        );
        controller
            .try_acquire_at(peer, now + Duration::from_secs(11))
            .unwrap();
    }

    const FAILED: PenaltyReason = PenaltyReason::AuthenticationFailed;

    fn address(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    #[test]
    fn the_penalty_doubles_up_to_the_maximum_and_a_login_ends_it() {
        let controller = AdmissionController::new(test_config());
        let peer = address("192.168.1.10");
        let mut now = Instant::now();
        for (index, seconds) in [5, 10, 20, 40, 80, 160, 320, 640, 1280, 2560, 3600, 3600]
            .into_iter()
            .enumerate()
        {
            let penalty = controller.penalise_at(peer, FAILED, now).unwrap();
            assert_eq!(penalty.duration, Duration::from_secs(seconds));
            assert_eq!(penalty.failures as usize, index + 1);
            assert_eq!(penalty.source.to_string(), "192.168.1.10/32");
            let end = now + penalty.duration;
            let early = controller.try_acquire_at(peer, end - Duration::from_millis(1));
            assert_eq!(early.unwrap_err(), RejectReason::Penalised);
            drop(controller.try_acquire_at(peer, end).unwrap());
            now = end;
        }
        // Another source is not affected.
        drop(
            controller
                .try_acquire_at(address("192.168.1.11"), now)
                .unwrap(),
        );

        let guard = controller
            .try_acquire_at(peer, now + Duration::from_secs(60))
            .unwrap();
        guard.mark_authenticated();
        let penalty = controller.penalise_at(peer, FAILED, now).unwrap();
        assert_eq!(penalty.duration, Duration::from_secs(5));
    }

    #[test]
    fn a_penalty_decays_and_is_forgotten() {
        let controller = AdmissionController::new(test_config());
        let peer = address("192.168.1.10");
        let now = Instant::now();
        for _ in 0..3 {
            controller.penalise_at(peer, FAILED, now).unwrap();
        }
        // It ends after 20 seconds. Then two steps go in 20 minutes.
        let later = now + Duration::from_secs(20) + 2 * PENALTY_DECAY;
        let penalty = controller.penalise_at(peer, FAILED, later).unwrap();
        assert_eq!(penalty.failures, 2);
        let state = controller.inner.lock().unwrap();
        assert_eq!(state.per_peer.len(), 1);
        drop(state);

        let much_later = later + 4 * PENALTY_DECAY;
        let _guard = controller
            .try_acquire_at(address("192.168.1.11"), much_later)
            .unwrap();
        let state = controller.inner.lock().unwrap();
        assert_eq!(state.per_peer.len(), 1);
    }

    #[test]
    fn a_source_is_an_address_or_an_ipv6_network() {
        let controller = AdmissionController::new(test_config());
        let now = Instant::now();
        let refused = |peer: &str| {
            controller
                .try_acquire_at(address(peer), now)
                .is_err_and(|reason| reason == RejectReason::Penalised)
        };
        controller.penalise_at(address("2001:db8:0:1::1"), FAILED, now);
        assert!(refused("2001:db8:0:1:ffff::9"));
        assert!(!refused("2001:db8:0:2::1"));
        controller.penalise_at(address("::ffff:192.0.2.1"), FAILED, now);
        assert!(refused("192.0.2.1"));
        assert!(!refused("192.0.2.2"));
        assert!(!refused("::ffff:192.0.2.3"));
    }

    #[test]
    fn exempt_sources_and_a_disabled_policy_give_no_penalty() {
        let mut config = test_config();
        config.penalties.exempt = vec!["10.1.0.0/16".parse().unwrap(), "::1".parse().unwrap()];
        let controller = AdmissionController::new(config.clone());
        let now = Instant::now();
        for exempt in ["10.1.2.3", "::ffff:10.1.2.3", "::1"] {
            assert_eq!(controller.penalise_at(address(exempt), FAILED, now), None);
        }
        for other in ["10.2.0.1", "::2"] {
            assert!(
                controller
                    .penalise_at(address(other), FAILED, now)
                    .is_some()
            );
        }
        config.penalties.enabled = false;
        let controller = AdmissionController::new(config);
        assert_eq!(
            controller.penalise_at(address("10.2.0.1"), FAILED, now),
            None
        );
    }

    #[test]
    fn networks_are_checked() {
        for good in [
            "0.0.0.0/0",
            "192.0.2.0/24",
            "192.0.2.1/32",
            "2001:db8::/32",
            "::/0",
        ] {
            assert_eq!(good.parse::<Network>().unwrap().to_string(), good);
        }
        for bad in [
            "",
            "host",
            "192.0.2.0/33",
            "192.0.2.1/24",
            "::1/129",
            "1.2.3.4/x",
        ] {
            assert!(bad.parse::<Network>().is_err(), "{bad}");
        }
        let everything: Network = "0.0.0.0/0".parse().unwrap();
        assert!(everything.contains(address("203.0.113.9")));
        assert!(!everything.contains(address("2001:db8::1")));
    }

    #[test]
    fn a_flood_of_sources_does_not_fill_the_memory() {
        let controller = AdmissionController::new(test_config());
        let now = Instant::now();
        let worst = address("192.0.2.1");
        for _ in 0..10 {
            controller.penalise_at(worst, FAILED, now);
        }
        for index in 0..3 * MAX_SOURCES as u32 {
            controller.penalise_at(Ipv4Addr::from(0x0a00_0000 + index).into(), FAILED, now);
        }
        assert!(controller.inner.lock().unwrap().per_peer.len() <= MAX_SOURCES);
        // The longest penalty is kept.
        assert_eq!(
            controller.try_acquire_at(worst, now).unwrap_err(),
            RejectReason::Penalised
        );
    }

    #[test]
    fn connections_are_refused_at_random_before_the_limit() {
        let mut config = test_config();
        config.max_unauth_connections_global = 100;
        config.startups_begin = 10;
        config.startups_rate = 30;
        let mut state = AdmissionState::new(config);
        for (present, percent) in [(0, 0), (9, 0), (10, 30), (55, 65), (99, 99), (100, 100)] {
            state.unauthenticated_connections = present;
            assert_eq!(state.refused_percent(), percent, "{present}");
        }
        assert!((0..1000).all(|_| random_percent() < 100));
    }

    #[test]
    fn enforces_per_subnet_limit() {
        let controller = AdmissionController::new(test_config());
        let now = Instant::now();

        let _a = controller
            .try_acquire_at(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), now)
            .unwrap();
        let _b = controller
            .try_acquire_at(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), now)
            .unwrap();
        let _c = controller
            .try_acquire_at(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)), now)
            .unwrap();

        let reject = controller
            .try_acquire_at(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 4)), now)
            .unwrap_err();
        assert_eq!(
            reject,
            RejectReason::TooManyUnauthenticatedConnectionsForSubnet
        );
    }

    #[test]
    fn cap_rejections_do_not_consume_rate_limit_tokens() {
        let mut config = test_config();
        config.max_unauth_connections_global = 1;
        config.max_unauth_connections_per_ip = 4;
        config.max_unauth_connections_per_subnet = 4;
        config.new_connections_burst_per_ip = 1;
        config.new_connections_per_minute_per_ip = 60;

        let controller = AdmissionController::new(config);
        let now = Instant::now();
        let holding_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
        let blocked_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 1, 1));

        let guard = controller.try_acquire_at(holding_peer, now).unwrap();

        let first_reject = controller
            .try_acquire_at(blocked_peer, now + Duration::from_millis(1))
            .unwrap_err();
        assert_eq!(
            first_reject,
            RejectReason::TooManyUnauthenticatedConnections
        );

        let second_reject = controller
            .try_acquire_at(blocked_peer, now + Duration::from_millis(2))
            .unwrap_err();
        assert_eq!(
            second_reject,
            RejectReason::TooManyUnauthenticatedConnections
        );

        drop(guard);

        controller
            .try_acquire_at(blocked_peer, now + Duration::from_millis(3))
            .unwrap();
    }
}
