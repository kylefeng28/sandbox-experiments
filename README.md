# Sinter

Experimental Rust execution monitor for Linux. This build observes execution opens. It cannot deny execution, verify publishers, track compiler outputs or prompt users. The policy library runs independently in tests.

Read the [design](docs/ARCHITECTURE.md) and [milestones](docs/TASKS.md).

## Try it

Use Linux with a Rust toolchain supporting edition 2024.

```sh
cargo build --locked
cargo test --workspace --locked
target/debug/sinterd inspect /usr/bin/true
sha256sum /usr/bin/true
```

For a live smoke test, run the following inside a disposable VM with fanotify support and CAP_SYS_ADMIN.

```sh
sudo target/debug/sinterd monitor /usr/bin
```

Launch /usr/bin/true from another terminal. Look for an open_exec JSON line with a matching SHA-256. Stop with Ctrl-C. The entire mount containing /usr/bin is observed, excluding nested mounts. Path hints may be stale or lossy. Output can contain sensitive paths. Keep it private.

A queue_overflow record means observations were lost. A measurement_error leaves the event without a digest. Hashing is synchronous, so large files and slow output can cause backlog. Notifications can merge and do not prove that a launch succeeded.
