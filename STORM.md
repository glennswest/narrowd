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

- RSA user keys are accepted, with SHA-2 signatures only, so the `rsa` crate is in the build. It is affected by RUSTSEC-2023-0071, a timing attack on private-key operations. The daemon only verifies RSA signatures, and its own host key is Ed25519. The update is tracked in [stormshell-admin#55](https://github.com/glennswest/stormshell-admin/issues/55).
- The upstream workflows in `.github` do not run for this branch.
