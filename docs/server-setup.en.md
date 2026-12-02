# Server setup and real-sshd verification

English | [中文](./server-setup.md)

Prerequisites: a Linux target and OpenSSH ≥ 7.2 (for the `restrict` option in
`authorized_keys`). Commands below run as root.

## 1. Account and directories

```bash
useradd --system --create-home --shell /usr/sbin/nologin push-env

install -m 0755 push-env-server /usr/local/bin/
install -d -o root   -g push-env -m 0750 /etc/push-env
install -d -o push-env -g push-env -m 0700 /var/lib/push-env
```

The `push-env` account only writes files. It needs neither a shell nor root.

## 2. Group permissions for the env file (no root needed to write)

Let new files inherit the application group automatically:

```bash
# Set the directory's group to app and enable setgid
chgrp app /srv/app-staging
chmod 2770 /srv/app-staging

# Put existing files in the app group too
chgrp app /srv/app-staging/.env
chmod 0640 /srv/app-staging/.env

# Add the push-env account to the app group
usermod -aG app push-env
```

When `push-env-server` runs as the `push-env` user, newly created `.env` files automatically
carry the `app` group; with `mode = "0640"` the application can read them.

## 3. Configuration

```bash
$EDITOR /etc/push-env/server.toml
chown root:push-env /etc/push-env/server.toml
chmod 0640 /etc/push-env/server.toml
```

See [`deploy/server.example.toml`](../deploy/server.example.toml). The file contains no
passphrase, only `salt + Argon2 parameters + Ed25519 public key`.

## 4. Restrict SSH to the writer

Generate a dedicated SSH key per developer (do not reuse a normal login key) and add it to
`/home/push-env/.ssh/authorized_keys`:

```
command="/usr/local/bin/push-env-server --stdio",restrict,no-pty ssh-ed25519 AAAA... alice@laptop
```

`restrict` disables port forwarding, agent forwarding, X11, pty, `~/.ssh/rc`, and more. The
forced command guarantees this key cannot get a shell and can only run the stdio protocol.

Also make sure `/etc/ssh/sshd_config` includes:

```
PermitUserEnvironment no
AllowTcpForwarding no
```

## 5. Developer machine

```bash
push-env key new alice            # hand the [[keys]] block to the admin for server.toml
push-env profile add work --ssh web1 --key alice --target app-staging
push-env use work
push-env doctor                   # checks config permissions, forced-command connectivity, file mode
```

`--ssh` takes a Host alias from `~/.ssh/config`; jump hosts, ports, and 2FA keep working as
configured.

## 6. How changes take effect (the tool does not reload)

The recommended approach is a systemd path unit, with zero intrusion:

```ini
# /etc/systemd/system/app-staging-env.path
[Path]
PathChanged=/srv/app-staging/.env
Unit=app-staging-env-reload.service

[Install]
WantedBy=paths.target
```

```ini
# /etc/systemd/system/app-staging-env-reload.service
[Service]
Type=oneshot
ExecStart=/bin/systemctl --no-block reload app-staging
```

```bash
systemctl daemon-reload
systemctl enable --now app-staging-env.path
```

## 7. Real-sshd end-to-end checklist

After installing a test machine or container following the steps above, run the following from
the developer machine:

```bash
# 1) Authentication and target list
push-env targets

# 2) Write a non-sensitive key; check the file and its permissions
push-env set SMOKE_TEST           # hidden value prompt
ssh push-env@test-host stat -c '%a %U:%G %n' /srv/app-staging/.env

# 3) Confirm the audit log has a record and no value
ssh push-env@test-host tail -n 3 /var/lib/push-env/audit.jsonl

# 4) Generate and roll back
push-env gen SMOKE_TOKEN --bytes 16
push-env versions
push-env rollback --to 1 --yes
push-env unset SMOKE_TEST
push-env doctor
```

Note: the test account must be able to `ssh push-env@test-host` for the forced command to
trigger. If sshd is not available locally, use a container:

```bash
docker run -d --name push-env-test -p 2222:22 \
  -v /path/to/push-env-server:/usr/local/bin/push-env-server:ro \
  linuxserver/openssh-server:latest
```

## 8. Checklist

- [ ] The `push-env` account has no login shell
- [ ] Every developer key carries `command=` and `restrict`
- [ ] `/etc/push-env/server.toml` is 0640, owned by root:push-env
- [ ] The env file is 0640 with the application group, and its directory has setgid
- [ ] `push-env doctor` reports no issues
- [ ] `audit.jsonl` contains no values
- [ ] To revoke a developer: remove their `[[keys]]` from `server.toml` and their key from
      `authorized_keys`
