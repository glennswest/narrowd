# The storm branch

`storm` is upstream `v0.3.5` (`f08ca21bba9d3f33f58d996f85f3c4a132200e93`, [cre4ture/narrowd](https://github.com/cre4ture/narrowd)) with our changes as commits. [stormshell-admin](https://github.com/glennswest/stormshell-admin) builds one commit of it for StormCOS nodes and for the `stormssh` package.

`main` and the other branches are upstream's and are not built.

## The SSH and SFTP libraries

`Cargo.toml` names one commit each of the `storm` branches of [glennswest/russh](https://github.com/glennswest/russh) and [glennswest/russh-sftp](https://github.com/glennswest/russh-sftp). `russh`, `russh-cryptovec`, `russh-util`, `pageant` and `russh-sftp` come from there, never from crates.io.

## Taking an upstream change

Only a reviewed merge brings upstream code in:

1. Fetch the upstream commit or tag, and read the whole diff from the last upstream commit taken. Read authentication, the pre-login sandbox, admission limits, key files and program execution line by line, and each new or changed dependency in `Cargo.lock`.
2. Merge it with `git merge --no-ff`. Never fast-forward, rebase or force-push `storm`. Keep the `russh` and `russh-sftp` lines on our forks.
3. In the merge message, name the upstream commits taken and what was checked.
4. Run `cargo test --locked`, then point stormshell-admin's `deploy/build-narrowd.sh` at the merge commit. Its build has to pass, with `test/narrowd.py`, before the merge is used.

## Where the policy differs from upstream's

- RSA user keys are accepted, with SHA-2 signatures only, so the `rsa` crate is in the build, at 0.10, which fixes RUSTSEC-2023-0071. An RSA host key signs with SHA-2 only too.
- Started as root, the daemon serves every local user, as described below. Upstream's packaged launcher refuses to run as root.
- The upstream workflows in `.github` do not run for this branch.

## Logins of local users

A daemon that runs as root lets each user of `/etc/passwd` log in, as OpenSSH does. Started by another user, it serves that user alone, as upstream does.

| Setting | Default for root | Difference from OpenSSH |
|---|---|---|
| `HostCertificate` | none | One for each `HostKey` that has one. A bad one is a warning in the log |
| `HostKey` | `/etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key`, those that exist | Also in PEM. If there is no key, an Ed25519 key is made |
| `RequiredRSASize` | `1024` | Not less than 1024. More than 8192 bits are not supported |
| `AuthorizedKeysFile` | `.ssh/authorized_keys .ssh/authorized_keys2` | `%h`, `%u` and `%%` are known. The options in front of a key are described below |
| `StrictModes` | `yes` | |
| `AllowUsers`, `DenyUsers`, `AllowGroups`, `DenyGroups` | everybody | `*`, `?` and `user@address`; no `!`, and no names of hosts |
| `PermitRootLogin` | `prohibit-password` | `yes` is the same, as there are no passwords |
| `TrustedUserCAKeys`, `AuthorizedPrincipalsFile` | `none` | |
| `RevokedKeys` | `none` | Public keys, one on each line: of users and of authorities. Revocation lists (KRL) are not read; a list that cannot be read refuses every login |
| `AuthorizedKeysCommand`, `AuthorizedKeysCommandUser` | `none` | `%u`, `%U`, `%h`, `%t`, `%k`, `%f` and `%%` are known; it has ten seconds |
| `ForceCommand` | `none` | `internal-sftp` takes no options |
| `ChrootDirectory` | `none` | |
| `PermitOpen`, `PermitListen` | `any` | |
| `AllowTcpForwarding` | `yes` | `AllowRemoteForwarding` after it sets that direction alone |
| `Match` | | `all`, `User`, `Group` and `Address`. An earlier block counts before a later one; outside of blocks, a later line replaces an earlier one |
| `Shell` | the user's own | |

Options in front of a key are kept as OpenSSH does: `command`, `from`, `expiry-time`, `restrict`, `pty`, `port-forwarding`, `permitopen`, `permitlisten`, and those with `no-`. Those about agents, X11, `environment`, `tunnel` and `user-rc` change nothing, because the daemon does none of that. A line with any other option approves nothing, as it may be a limit. `from` takes addresses, networks and address patterns; names of hosts are not looked up. A time without `Z` is in UTC and not in local time.

**Certificates.** A login with one needs an authority that is in `TrustedUserCAKeys`, or behind `cert-authority` in the user's own keys file. The certificate has to be for users, for now, and for a name: the user's, or one in `principals=` or `AuthorizedPrincipalsFile`. One without names is refused. `force-command` and `source-address` are kept, and any other critical option refuses the certificate. A terminal and forwarding need `permit-pty` and `permit-port-forwarding` in it. Certificates need a daemon that runs as root.

`TrustedUserCAKeys`, `RevokedKeys` and the program of `AuthorizedKeysCommand` must be out of reach of everybody but root, with every directory above them.

A user with an expired account, or whose shell is `nologin` or `false`, is refused, and while `/etc/nologin` exists only root can log in. A locked password does not matter. The reason for a refusal is logged and never sent. PAM is not used, so its limits, its session setup and accounts from outside `/etc/passwd` do not exist here.

Three kinds of process do this (`src/accounts.rs`, `src/executor.rs`):

1. The one that talks to the network. Before it accepts a connection it gives up opening files and starting programs.
2. A helper as root that reads accounts and key files. It decides about each key, and for a login it starts the third.
3. One helper for each login. It becomes the user before it does anything else, runs the user's programs, SFTP and forwarding, and ends with the connection.

The helper trusts the first process with nothing, because that one reads what strangers send. For a login it wants what the client signed, and verifies the signature, the user name in it and the key or certificate again. A signature opens one login: the helper remembers the last 65536 sessions. It takes its settings once, at the start.

The helper also works out what a login may do (`src/rules.rs`), from the settings and from the options of the key, and the login's own helper keeps to it. So a forced command, a refused terminal or a refused forward holds against the first process too. **What it takes from that process is the client's address**, for `from`, `Match Address` and `user@address`: they do not hold against someone who has taken that process over.

**Known limit:** one process serves all connections, where OpenSSH has one for each. Someone who takes it over cannot log in as a user who is not there, but controls the connections of everybody who is, and of everybody who logs in after that. That process also holds the host keys.

## A socket from a service manager

With `--listener-on-stdin` the daemon takes the listening TCP socket that is its standard input, and `ListenAddress` and `Port` do not count. stormshell-admin's launcher starts it so when systemd or rustysd holds the port. The daemon puts `/dev/null` in its place before anything else, so no program of a login has the socket.

## Sessions that outlive their connection

A client that asks for it can lose its link, log in again from any address, and go on with the same shell or command (`src/resume.rs`; `ssh` in stormshell-admin does). Other clients notice nothing: without the request, a session ends with its connection.

- The client sends `STORMSSH_RESUME` as an environment variable before it starts the session: `start TOKEN`, and to come back `attach TOKEN COUNT`. The daemon answers with a failure if it will not do that, as OpenSSH does for an unknown variable.
- Nothing is lost or doubled: `COUNT` is how much output the client has, and the answer begins with how much input arrived. The daemon keeps the last 4 MiB that it sent, and 4 MiB more while nobody is there. Then the program waits.
- The way to the client's agent, if it was allowed, leads to the agent of the client that came back.
- To come back takes a login as the same user with the same limits, so a key with a forced command does not reach the session of another key. The token alone opens nothing.
- A session without a client ends after `SessionResumeTime` (default `1h`; `0` turns all this off). One that the client closes ends at once. A user has at most 64 of them, and none survives a restart of the daemon.
- The subsystem `sessions@stormssh` lists the user's sessions, and ` end NUMBER` behind the name ends one. Root sees those of all users.

The first process holds these sessions, like all others, so its known limit counts for them too.

## Agent forwarding

`ssh -A` works if `AllowAgentForwarding` and the options of the key or certificate allow it. The login's own helper makes the socket, in a new directory under `/tmp` that only its user can enter, and sets `SSH_AUTH_SOCK` itself, so that the network process cannot name another one. Each connection to the socket becomes a channel to the client.

## The old scp protocol

`scp -O`, and `scp` before OpenSSH 9, start `scp` on the server. The daemon's program does that work when it is started under the name `scp` (`src/scp.rs`). If there is a link `bin/scp` next to the program, a login gets that directory at the end of its `PATH`, so an installed `scp` is used before it. It is only the server's side (`-t`, `-f`) and copies nothing by itself. It runs as the user, like any other command.

## Clients that do not log in

A connection that ends without a login makes the daemon refuse its source for a while, before any key exchange. This replaces upstream's ban after eight failures.

| Setting | Default | |
|---|---|---|
| `PerSourcePenalties` | `authfail:5s grace-exceeded:10s crash:10s max:1h` | The first time for a failed login, for no login in time, and for a client that breaks the protocol. `no` turns it off |
| `PerSourcePenaltyExemptList` | empty | Networks that get no penalty |
| `PerSourceNetBlockSize` | `32:64` | What one source is: an IPv4 address, an IPv6 /64 |
| `MaxStartups` | `16` | Connections without a login: `full`, or OpenSSH's `begin:rate:full` |
| `MaxAuthTries` | `4` | |
| `ServerVersion` | `ssh` | What follows `SSH-2.0-` in the banner |

- The time doubles with each such connection, and loses one step for every ten minutes without one. A login ends it. OpenSSH adds the times up instead.
- One connection counts once, whatever number of keys it tries. A client that connects and leaves, as a health check does, gets no penalty.
- 16384 sources are remembered. Under a flood the ones whose penalty ends first are forgotten.
- Each penalty is logged: `event=penalty source=192.0.2.1/32 reason=authfail seconds=5 failures=1`.
- `narrowd -T` prints the settings that are in force.

Everybody behind one address is one source, and one login ends the penalty for all of them.

## A closed port that opens for a knock

With `KnockKeysFile` nobody can connect until a signed UDP packet has come from the same address (`src/knock.rs`). Without it nothing of this happens.

| Setting | Default | |
|---|---|---|
| `KnockKeysFile` | `none` | Public keys, one on each line, without options. Read at the start. As root, only root may be able to change it |
| `KnockPort` | `62201` | UDP, at the address of the listener |
| `KnockOpenTime` | `60s` | How long new connections can come from that address |

- **The packet** is the line `stormssh-knock 1 SECONDS RANDOM` and what `ssh-keygen -Y sign -n knock@stormssh` makes of it. `SECONDS` is the time since 1970, and `RANDOM` is 32 hexadecimal digits.
- **It counts once**, and only if its time is within two minutes of ours and it is not older than the service. So the clocks have to be right.
- **Others see no port:** a classic BPF filter at the listening socket makes the kernel drop their packets, without an answer (`tcp_filter` in `net/ipv4/tcp_ipv4.c`, Linux mainline at 204d9a62039b). The daemon needs `CAP_NET_ADMIN` for that (`net/core/sock.c`), which root has, but not in every container. Without it the log has `event=knock_filter result=failure`, connections are closed at once, and the port can be seen.
- **Connections go on** when the time is over. At most 128 addresses are open at once.
- A knock opens the port and nothing else: the login is the same as without it, and penalties count.
- It does not work with `--listener-on-stdin`, because before the first connection nobody would hear a knock. The daemon refuses to start then.

**Limits:** everybody behind the same address can connect too. Somebody who can stop the packet on its way and send it from another address can open the port for that one. The same packet also works at another server that has the key, because it does not name the server.

## What a scanner sees

The banner names no software. An unknown user, a user without the key and a refused account get the same answer after the same time. The list of algorithms is the same on every connection, but it still differs from OpenSSH's, so a scanner can tell that this is another server.
