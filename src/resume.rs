//! Sessions that outlive their connection. A client that asked for it can come back
//! after its link was lost, log in again, and go on where it was: it gets the output
//! that it had not received, and says again what the program had not received.
//!
//! A client asks in the environment variable [`VARIABLE`] of a new session: `start
//! TOKEN`, or `attach TOKEN COUNT` with the number of bytes of output that it has. The
//! answer to `attach` begins with eight bytes: how many bytes of its input arrived.
//! The token is of the client's making. It is worth nothing without a login of the
//! same user with the same limits.

use std::collections::{HashMap, VecDeque};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use log::info;
use russh::server::{Handle, Msg};
use russh::{Channel, ChannelMsg, ChannelReadHalf, ChannelWriteHalf};
use tokio::sync::mpsc::{self, Permit};
use tokio::sync::oneshot;
use tokio::time::Instant;

use crate::executor::{ProcessInput, ProcessOutput};
use crate::rules::Limits;
use crate::sshd::AgentLink;

pub const VARIABLE: &str = "STORMSSH_RESUME";
/// How much output is kept after it was sent. It may be lost with the link: up to the
/// client's window, which is half of this in our client.
const KEPT: u64 = 4 * 1024 * 1024;
/// How much output waits for a client. After that the program waits.
const WAITING: u64 = 4 * 1024 * 1024;
const MAX_PART: usize = 32 * 1024;
const MAX_FOR_USER: usize = 64;
/// For a client that is there and does not say that it has everything.
const LAST_WORD: Duration = Duration::from_secs(60);

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Wish {
    Start(String),
    Attach(String, u64),
}

impl Wish {
    pub fn parse(text: &str) -> Option<Self> {
        let words = text.split(' ').collect::<Vec<_>>();
        let token = words.get(1)?;
        if token.len() != 32 || !token.bytes().all(|letter| letter.is_ascii_hexdigit()) {
            return None;
        }
        match words[..] {
            ["start", token] => Some(Self::Start(token.to_string())),
            ["attach", token, count] => Some(Self::Attach(token.to_string(), count.parse().ok()?)),
            _ => None,
        }
    }
}

/// The last part of the output, by its place in the whole.
#[derive(Default)]
struct Log {
    /// Whether it is standard error, and the data.
    parts: VecDeque<(bool, Vec<u8>)>,
    start: u64,
    end: u64,
}

impl Log {
    fn push(&mut self, is_error: bool, data: &[u8]) {
        self.end += data.len() as u64;
        match self.parts.back_mut() {
            Some((kind, last)) if *kind == is_error && last.len() + data.len() <= MAX_PART => {
                last.extend_from_slice(data);
            }
            _ => self.parts.push_back((is_error, data.to_vec())),
        }
    }

    /// Forget what is far behind the place up to which it was sent.
    fn trim(&mut self, sent: u64) {
        while let Some((_, first)) = self.parts.front()
            && self.start + first.len() as u64 + KEPT <= sent
        {
            self.start += first.len() as u64;
            self.parts.pop_front();
        }
    }

    /// The rest of the part that this place is in.
    fn after(&self, place: u64) -> Option<(bool, &[u8])> {
        let mut start = self.end;
        for (is_error, part) in self.parts.iter().rev() {
            if start <= place {
                break;
            }
            start -= part.len() as u64;
            if start <= place {
                return Some((*is_error, &part[(place - start) as usize..]));
            }
        }
        None
    }
}

struct Attachment {
    channel: Channel<Msg>,
    received: u64,
    peer: String,
    done: oneshot::Sender<bool>,
}

enum Order {
    Attach(Attachment),
    End,
}

struct Entry {
    id: u64,
    limits: Limits,
    command: Option<String>,
    started: u64,
    attached: Arc<AtomicBool>,
    orders: mpsc::Sender<Order>,
    /// Leads to the agent of the client that is there.
    agent: Option<Arc<AgentLink>>,
}

#[derive(Default)]
struct Table {
    last_id: u64,
    /// By user and token.
    entries: HashMap<(String, String), Entry>,
}

#[derive(Clone, Default)]
pub struct Sessions(Arc<Mutex<Table>>);

/// A program that has been started for a session.
pub struct Program {
    pub inputs: mpsc::Sender<ProcessInput>,
    pub outputs: mpsc::Receiver<ProcessOutput>,
    pub command: Option<String>,
    /// How long it waits for a client that has lost its connection.
    pub time: Duration,
    pub agent: Option<Arc<AgentLink>>,
    /// Lives as long as the session.
    pub _login: Arc<dyn Send + Sync>,
}

impl Sessions {
    fn table(&self) -> MutexGuard<'_, Table> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn grants(&self, user: &str, limits: &Limits, wish: &Wish) -> bool {
        let table = self.table();
        match wish {
            Wish::Start(token) => {
                let own = table.entries.keys().filter(|(name, _)| name == user);
                own.count() < MAX_FOR_USER
                    && !table
                        .entries
                        .contains_key(&(user.to_string(), token.clone()))
            }
            // Another key of the user may have other limits.
            Wish::Attach(token, _) => table
                .entries
                .get(&(user.to_string(), token.clone()))
                .is_some_and(|entry| entry.limits == *limits),
        }
    }

    pub fn start(
        &self,
        user: &str,
        limits: &Limits,
        token: String,
        channel: Channel<Msg>,
        peer: String,
        mut program: Program,
    ) {
        let (orders, received) = mpsc::channel(4);
        let attached = Arc::new(AtomicBool::new(true));
        let key = (user.to_string(), token);
        let id = {
            let mut table = self.table();
            table.last_id += 1;
            let entry = Entry {
                id: table.last_id,
                limits: limits.clone(),
                command: program.command.clone(),
                started: SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map_or(0, |since| since.as_secs()),
                attached: Arc::clone(&attached),
                orders,
                agent: program.agent.take(),
            };
            let id = entry.id;
            table.entries.insert(key.clone(), entry);
            id
        };
        let (read, write) = channel.split();
        let keeper = Keeper {
            name: format!("id={id} user={user}"),
            time: program.time,
            log: Log::default(),
            sent: 0,
            arrived: 0,
            client: Some(Attached {
                read,
                write: Arc::new(write),
            }),
            is_attached: attached,
            deadline: Instant::now(),
            status: None,
            ended: false,
            told: false,
            input_ended: false,
        };
        info!("event=session_start {} peer={peer}", keeper.name);
        let sessions = self.clone();
        tokio::spawn(async move {
            keeper.run(program, received).await;
            // Another session may have taken the name after this one was given up.
            let mut table = sessions.table();
            if table.entries.get(&key).is_some_and(|entry| entry.id == id) {
                table.entries.remove(&key);
            }
        });
    }

    /// Whether the session is there and still has what this client lacks.
    pub async fn attach(
        &self,
        user: &str,
        limits: &Limits,
        (token, received): (String, u64),
        channel: Channel<Msg>,
        peer: String,
        agent: Option<Handle>,
    ) -> bool {
        let (orders, link) = {
            let table = self.table();
            let entry = table.entries.get(&(user.to_string(), token));
            match entry.filter(|entry| entry.limits == *limits) {
                Some(entry) => (entry.orders.clone(), entry.agent.clone()),
                None => return false,
            }
        };
        let (done, answer) = oneshot::channel();
        let attachment = Attachment {
            channel,
            received,
            peer,
            done,
        };
        let is_back =
            orders.send(Order::Attach(attachment)).await.is_ok() && answer.await.unwrap_or(false);
        if let (true, Some(link), Some(agent)) = (is_back, link, agent) {
            link.redirect(agent);
        }
        is_back
    }

    /// A line for each session: its number, whether a client is there, when it began
    /// in seconds since 1970, the user, and the command. Root sees those of everybody.
    pub fn list(&self, user: &str) -> String {
        let table = self.table();
        let mut lines = table
            .entries
            .iter()
            .filter(|((name, _), _)| name == user || user == "root")
            .map(|((name, _), entry)| {
                let state = if entry.attached.load(Ordering::Relaxed) {
                    "attached"
                } else {
                    "detached"
                };
                let command = entry.command.as_deref().unwrap_or("-");
                let line = format!(
                    "{}\t{state}\t{}\t{name}\t{}\n",
                    entry.id,
                    entry.started,
                    command.escape_debug()
                );
                (entry.id, line)
            })
            .collect::<Vec<_>>();
        lines.sort();
        lines.into_iter().map(|(_, line)| line).collect()
    }

    pub async fn end(&self, user: &str, id: u64) -> bool {
        let orders = {
            let table = self.table();
            let mut entries = table.entries.iter();
            entries
                .find(|((name, _), entry)| entry.id == id && (name == user || user == "root"))
                .map(|(_, entry)| entry.orders.clone())
        };
        match orders {
            Some(orders) => orders.send(Order::End).await.is_ok(),
            None => false,
        }
    }
}

struct Attached {
    read: ChannelReadHalf,
    write: Arc<ChannelWriteHalf<Msg>>,
}

/// The length of what was sent, or that the link is gone.
type Sending = Pin<Box<dyn Future<Output = Option<u64>> + Send>>;

/// Stands between the program and whichever client is there.
struct Keeper {
    name: String,
    time: Duration,
    log: Log,
    /// The place in the output up to which this client got it.
    sent: u64,
    /// How much input went to the program.
    arrived: u64,
    client: Option<Attached>,
    is_attached: Arc<AtomicBool>,
    /// When it ends without a client, or without the last word of one.
    deadline: Instant,
    status: Option<u32>,
    ended: bool,
    /// The client was told that the program has ended.
    told: bool,
    input_ended: bool,
}

async fn receive<'a>(
    client: &mut Option<Attached>,
    inputs: &'a mpsc::Sender<ProcessInput>,
) -> (Option<ChannelMsg>, Option<Permit<'a, ProcessInput>>) {
    let Some(client) = client else {
        return std::future::pending().await;
    };
    // Nothing is taken from the client that the program has no room for. After its
    // end there is no permit, and the client still has a last word.
    let permit = inputs.reserve().await.ok();
    (client.read.wait().await, permit)
}

async fn finish(sending: &mut Option<Sending>) -> Option<u64> {
    match sending {
        Some(sending) => sending.await,
        None => std::future::pending().await,
    }
}

impl Keeper {
    async fn run(mut self, mut program: Program, mut orders: mpsc::Receiver<Order>) {
        let mut sending: Option<Sending> = None;
        loop {
            if sending.is_none() {
                sending = self.next_to_send();
            }
            let has_room = self.log.end - self.sent.min(self.log.end) < WAITING;
            tokio::select! {
                output = program.outputs.recv(), if !self.ended && has_room => match output {
                    Some(ProcessOutput::Stdout(data)) => self.log.push(false, &data),
                    Some(ProcessOutput::Stderr(data)) => self.log.push(true, &data),
                    Some(ProcessOutput::ExitStatus(status)) => self.status = Some(status),
                    None => self.ended = true,
                },
                sent = finish(&mut sending) => {
                    sending = None;
                    match sent {
                        Some(length) => {
                            self.sent += length;
                            self.log.trim(self.sent);
                        }
                        None => self.detach(),
                    }
                }
                (message, permit) = receive(&mut self.client, &program.inputs) => match message {
                    None => {
                        sending = None;
                        self.detach();
                    }
                    Some(ChannelMsg::Close) => break,
                    Some(message) => {
                        if let (Some(input), Some(permit)) = (self.input(message), permit) {
                            permit.send(input);
                        }
                    }
                },
                order = orders.recv() => match order {
                    Some(Order::Attach(attachment)) => {
                        if let Some(first) = self.attach(attachment) {
                            sending = Some(first);
                        }
                    }
                    Some(Order::End) | None => break,
                },
                () = tokio::time::sleep_until(self.deadline), if self.client.is_none() || self.told => break,
            }
        }
        info!("event=session_end {}", self.name);
        // The program gets the end of the connection, as without this module.
        // It may take a while to get to a program that does not read its input.
        program.outputs.close();
        tokio::spawn(async move {
            let program = program;
            let _ = program.inputs.send(ProcessInput::Close).await;
        });
        if let Some(client) = self.client {
            let _ = client.write.close().await;
        }
    }

    fn next_to_send(&mut self) -> Option<Sending> {
        let write = Arc::clone(&self.client.as_ref()?.write);
        if let Some((is_error, data)) = self.log.after(self.sent) {
            let data = data.to_vec();
            let length = data.len() as u64;
            return Some(Box::pin(async move {
                let result = if is_error {
                    write.extended_data_bytes(1, data).await
                } else {
                    write.data_bytes(data).await
                };
                result.ok().map(|()| length)
            }));
        }
        if !self.ended || self.told {
            return None;
        }
        self.told = true;
        self.deadline = Instant::now() + LAST_WORD;
        let status = self.status;
        Some(Box::pin(async move {
            if let Some(status) = status {
                write.exit_status(status).await.ok()?;
            }
            write.eof().await.ok().map(|()| 0)
        }))
    }

    fn input(&mut self, message: ChannelMsg) -> Option<ProcessInput> {
        if let ChannelMsg::Data { data } = &message {
            self.arrived += data.len() as u64;
        }
        if matches!(message, ChannelMsg::Eof) && std::mem::replace(&mut self.input_ended, true) {
            return None;
        }
        crate::sshd::to_process_input(message)
    }

    fn detach(&mut self) {
        if self.client.take().is_none() {
            return;
        }
        info!("event=session_detached {}", self.name);
        self.is_attached.store(false, Ordering::Relaxed);
        self.told = false;
        self.deadline = Instant::now() + self.time;
    }

    /// The first thing to send to the new client, which takes the place of any other.
    fn attach(&mut self, attachment: Attachment) -> Option<Sending> {
        let Attachment {
            channel,
            received,
            peer,
            done,
        } = attachment;
        let is_there = (self.log.start..=self.log.end).contains(&received);
        if done.send(is_there).is_err() || !is_there {
            return None;
        }
        info!("event=session_attached {} peer={peer}", self.name);
        let (read, write) = channel.split();
        let write = Arc::new(write);
        let new = Attached {
            read,
            write: Arc::clone(&write),
        };
        if let Some(old) = self.client.replace(new) {
            // Its link is most likely dead, so nobody waits for this.
            tokio::spawn(async move { old.write.close().await });
        }
        self.is_attached.store(true, Ordering::Relaxed);
        self.sent = received;
        self.told = false;
        let arrived = self.arrived.to_be_bytes().to_vec();
        Some(Box::pin(async move {
            write.data_bytes(arrived).await.ok().map(|()| 0)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOKEN: &str = "0123456789abcdef0123456789abcdef";

    #[test]
    fn reads_what_a_client_wants() {
        assert_eq!(
            Wish::parse(&format!("start {TOKEN}")),
            Some(Wish::Start(TOKEN.to_string()))
        );
        assert_eq!(
            Wish::parse(&format!("attach {TOKEN} 77")),
            Some(Wish::Attach(TOKEN.to_string(), 77))
        );
        for bad in [
            "",
            "start",
            "start x",
            &format!("start {TOKEN} 1"),
            &format!("attach {TOKEN}"),
            &format!("attach {TOKEN} -1"),
            &format!("stop {TOKEN}"),
        ] {
            assert_eq!(Wish::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_log_gives_every_place_that_it_still_has() {
        let mut log = Log::default();
        log.push(false, b"abc");
        log.push(false, b"de");
        log.push(true, b"fg");
        assert_eq!(log.parts.len(), 2);
        assert_eq!(log.after(0), Some((false, &b"abcde"[..])));
        assert_eq!(log.after(4), Some((false, &b"e"[..])));
        assert_eq!(log.after(5), Some((true, &b"fg"[..])));
        assert_eq!(log.after(7), None);
        log.trim(7);
        assert_eq!(log.start, 0);
        let part = vec![7; MAX_PART];
        while log.end < 3 * KEPT {
            log.push(false, &part);
        }
        log.trim(2 * KEPT);
        assert!(log.start > KEPT - 2 * MAX_PART as u64 && log.start <= KEPT);
        let (_, rest) = log.after(log.start).unwrap();
        assert_eq!(rest.len(), MAX_PART);
    }

    #[tokio::test]
    async fn a_session_is_for_one_user_with_the_same_limits() {
        let sessions = Sessions::default();
        let (orders, mut received) = mpsc::channel(1);
        let limits = Limits::default();
        let entry = Entry {
            id: 5,
            limits: limits.clone(),
            command: Some("a\tb".to_string()),
            started: 9,
            attached: Arc::default(),
            orders,
            agent: None,
        };
        let key = ("admin".to_string(), TOKEN.to_string());
        sessions.table().entries.insert(key, entry);
        let attach = Wish::Attach(TOKEN.to_string(), 0);
        assert!(sessions.grants("admin", &limits, &attach));
        assert!(!sessions.grants("other", &limits, &attach));
        let others = Limits {
            tty: false,
            ..Limits::default()
        };
        assert!(!sessions.grants("admin", &others, &attach));
        let start = Wish::Start(TOKEN.to_string());
        assert!(!sessions.grants("admin", &limits, &start));
        assert!(sessions.grants("other", &limits, &start));

        let line = "5\tdetached\t9\tadmin\ta\\tb\n";
        assert_eq!(sessions.list("admin"), line);
        assert_eq!(sessions.list("root"), line);
        assert_eq!(sessions.list("other"), "");
        assert!(!sessions.end("other", 5).await && !sessions.end("admin", 6).await);
        assert!(sessions.end("admin", 5).await);
        assert!(matches!(received.recv().await, Some(Order::End)));
    }
}
