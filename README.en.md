# push-env

English | [中文](./README.md)

Move secrets out of local files, git, and CI variables, and into env files on the servers.

- `push-env`: the developer-side CLI. It calls the writer on the server **over SSH**; the
  passphrase is entered by hand for every command.
- `push-env-server`: the server-side binary, invoked via an SSH forced command with `--stdio`.
  It only writes env files.
- Neither side stores reusable credentials: the server keeps only
  `salt + Argon2 parameters + Ed25519 public key`, and the developer machine keeps only
  `host + key id + target id`.

See "Key conventions" below for the design highlights; the full internal design document is
not published with this repository.

## Status

- [x] **M0** workspace, `push-env-core::envfile` (parse / render / incremental edits)
- [x] **M1** authentication (Argon2id 32 MiB → Ed25519 challenge signature), magic framing, protocol messages
- [x] **M2** server: `--stdio` handshake, targets / keys / mutate, atomic writes, flock, snapshots, audit
- [x] **M3** CLI: key / profile / use / targets / keys / set / unset / import / diff
- [x] **M4** `gen`, `versions` / `rollback`, `--group` fan-out, `drift`, `doctor`

For deployment and verification against a real sshd, see
[docs/server-setup.en.md](./docs/server-setup.en.md).

97 tests plus one end-to-end script, all passing:

```bash
cargo test                                     # 97 tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
./scripts/e2e.sh                               # full local smoke test without sshd
```

## Quick start

```bash
# 1. Developer machine: generate a key registration block
#    (type a passphrase -> prints TOML containing only the public key)
push-env key new alice

# 2. Server: append the printed [[keys]] block to /etc/push-env/server.toml,
#    then configure [[targets]] (see deploy/server.example.toml)

# 3. Developer machine: configure the connection
push-env profile add work --ssh web1 --key alice --target app-staging
push-env use work

# 4. Day to day
push-env targets
push-env keys
push-env set DATABASE_URL                  # hidden value prompt, then passphrase
echo "$VALUE" | push-env set API_KEY --stdin
push-env diff ./local.env                  # compares key names and value hashes only
push-env import --from-file .env --dry-run
push-env gen JWT_SECRET --bytes 32         # generated on the server, value not returned
push-env versions
push-env rollback --to 3 --yes
push-env unset OLD_KEY

# 5. Multiple hosts (fan-out from the CLI)
push-env set SHARED --group staging --stdin
push-env gen TOKEN --group staging         # generated once, identical on every node
push-env drift --group staging             # compares keys and value_hash across hosts
push-env drift --group staging --check     # non-zero exit on drift (CI gate)
push-env doctor
```

## Development

Rust stable (`rustup`) is required. `rust-toolchain.toml` pins the toolchain.

```bash
cargo test -p push-env-core   # core crate only, fastest
cargo test                    # whole workspace
cargo build --release
```

> `PUSH_ENV_TEST_PASSPHRASE` only works in **debug** builds
> (`#[cfg(debug_assertions)]`) for `scripts/e2e.sh`; that branch does not exist in release
> builds, which always require input from the tty.

## Layout

```
crates/core     # envfile, auth, codec, framing, protocol, config schema
crates/cli      # bin push-env
crates/server   # bin push-env-server --stdio
deploy/         # server.toml and authorized_keys examples
docs/           # server deployment and real-sshd verification checklist
scripts/e2e.sh  # end-to-end test with a fake ssh and the real server
```

## Key conventions

**envfile**

- Untouched lines are preserved byte for byte, so `EnvFile::parse(s).render() == s` holds for
  any input (including mixed line endings);
- Modified lines are encoded canonically for `Format::Dotenv | Systemd | Shell` and can be
  parsed back by the same implementation;
- When a key is defined more than once, `set` updates the last line and removes earlier
  duplicates.

**Authentication**

- The passphrase is used locally only, to derive an Ed25519 private key via
  `Argon2id(passphrase, salt)`. It is **never sent and never written to disk**;
- The server sends a one-time nonce; the client signs `push-env/v1|<key>|<nonce>` and the
  server verifies the signature with the public key;
- An unknown key still receives a fake challenge with a random salt, preventing account
  enumeration.

**Writes**

- Paths come only from the server configuration; the CLI can only reference a target id;
- Reads reject symlinks (`lstat` + `O_NOFOLLOW`); writes use a temp file + fsync + rename +
  fsync(dir);
- Each target is serialized with `flock`; `rev` increases monotonically, with `expect_rev`
  optimistic locking;
- A snapshot stores the complete content of every rev; `rollback --to <rev>` restores it and
  produces a new rev;
- The audit log records key names and revs only, **never values**.

**Multi-host fan-out (`--group`)**

- Each member is pre-checked with a dry run (auth, target, `expect_rev`); if any member fails,
  nothing is written anywhere;
- Then hosts are written one by one with atomic writes and reported one by one; partial
  failure exits with code 4 and lists the failed members;
- Cross-host transactions are not promised; consistency is checked with `drift` (comparing
  value_hash);
- `gen --group` generates the value once on the CLI and fans it out, so all nodes share it.

**Configuration precedence**

- profile: `--profile` > `PUSH_ENV_PROFILE` > repo `.push-env.toml` > `default_profile`;
- target: `--target` > repo `.push-env.toml` > `profile.default_target`;
- The repo-level `.push-env.toml` contains pointers only (profile / target) and is safe to commit.
