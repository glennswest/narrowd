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

- RSA user keys are accepted, with SHA-2 signatures only, so the `rsa` crate is in the build. It is affected by RUSTSEC-2023-0071, a timing attack on private-key operations. The daemon only verifies RSA signatures: an RSA host key is left out, with a line in the log. The update is tracked in [stormshell-admin#55](https://github.com/glennswest/stormshell-admin/issues/55).
- Started as root, the daemon serves every local user, as described below. Upstream's packaged launcher refuses to run as root.
- The upstream workflows in `.github` do not run for this branch.

## Logins of local users

A daemon that runs as root lets each user of `/etc/passwd` log in, as OpenSSH does. Started by another user, it serves that user alone, as upstream does.

| Setting | Default for root | Difference from OpenSSH |
|---|---|---|
| `HostKey` | `/etc/ssh/ssh_host_{ed25519,ecdsa,rsa}_key`, those that exist | An RSA key is not used. If there is no key, an Ed25519 key is made |
| `AuthorizedKeysFile` | `.ssh/authorized_keys .ssh/authorized_keys2` | A line with options in front of the key is not used. `%h`, `%u` and `%%` are known |
| `StrictModes` | `yes` | |
| `AllowUsers` | everybody | Names only; a pattern is an error |
| `Shell` | the user's own | |

A user with an expired account, or whose shell is `nologin` or `false`, is refused, and while `/etc/nologin` exists only root can log in. A locked password does not matter. The reason for a refusal is logged and never sent. PAM is not used, so its limits, its session setup and accounts from outside `/etc/passwd` do not exist here.

Three kinds of process do this (`src/accounts.rs`, `src/executor.rs`):

1. The one that talks to the network. Before it accepts a connection it gives up opening files and starting programs.
2. A helper as root that reads accounts and key files. It decides about each key, and for a login it starts the third.
3. One helper for each login. It becomes the user before it does anything else, runs the user's programs, SFTP and forwarding, and ends with the connection.

The helper trusts the first process with nothing, because that one reads what strangers send. For a login it wants what the client signed, and verifies the signature, the user name in it and the key again. A signature opens one login: the helper remembers the last 65536 sessions. It takes its settings once, at the start.

**Known limit:** one process serves all connections, where OpenSSH has one for each. Someone who takes it over cannot log in as a user who is not there, but controls the connections of everybody who is, and of everybody who logs in after that. That process also holds the host keys.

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

The banner names no software. An unknown user, a user without the key and a refused account get the same answer after the same time. The list of algorithms is the same on every connection, but it still differs from OpenSSH's, so a scanner can tell that this is another server.
