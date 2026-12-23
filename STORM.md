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

**Known limit:** the first process verifies the client's signature and tells the second who has logged in. Someone who takes over the first process can therefore ask for a login as any user. The sandbox makes that harder and does not prevent it. OpenSSH's monitor verifies the signature itself.
