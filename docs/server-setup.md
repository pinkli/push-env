# 服务器部署与真实 sshd 验证

[English](./server-setup.en.md) | 中文

前置：Linux 目标机，OpenSSH ≥ 7.2（支持 `authorized_keys` 的 `restrict` 选项）。
以下命令以 root 执行。

## 1. 账号与目录

```bash
useradd --system --create-home --shell /usr/sbin/nologin push-env

install -m 0755 push-env-server /usr/local/bin/
install -d -o root   -g push-env -m 0750 /etc/push-env
install -d -o push-env -g push-env -m 0700 /var/lib/push-env
```

`push-env` 账号只负责写文件，不需要 shell，也不需要 root。

## 2. env 文件的组权限（不需要 root 写文件）

让新文件自动继承应用组：

```bash
# 目录属组设为 app，并加 setgid
chgrp app /srv/app-staging
chmod 2770 /srv/app-staging

# 已有文件也归到 app 组
chgrp app /srv/app-staging/.env
chmod 0640 /srv/app-staging/.env

# push-env 账号加入 app 组
usermod -aG app push-env
```

这样 `push-env-server` 以 `push-env` 用户运行时，新建的 `.env`
会自动带上 `app` 组，配合 `mode = "0640"` 即可让应用读到。

## 3. 配置

```bash
$EDITOR /etc/push-env/server.toml
chown root:push-env /etc/push-env/server.toml
chmod 0640 /etc/push-env/server.toml
```

示例见 [`deploy/server.example.toml`](../deploy/server.example.toml)。
文件里没有口令，只有 `salt + Argon2 参数 + Ed25519 公钥`。

## 4. 限制 SSH 只能执行写入程序

为每个开发者生成一把专用的 SSH key（不要复用日常登录 key），写入
`/home/push-env/.ssh/authorized_keys`：

```
command="/usr/local/bin/push-env-server --stdio",restrict,no-pty ssh-ed25519 AAAA... alice@laptop
```

`restrict` 会关闭端口转发、agent 转发、X11、pty、`~/.ssh/rc` 等；
强制命令保证这个 key 拿不到 shell，只能跑 stdio 协议。

建议同时确认 `/etc/ssh/sshd_config`：

```
PermitUserEnvironment no
AllowTcpForwarding no
```

## 5. 开发机

```bash
push-env key new alice            # 把输出的 [[keys]] 块交给管理员贴进 server.toml
push-env profile add work --ssh web1 --key alice --target app-staging
push-env use work
push-env doctor                   # 检查配置权限、forced command 连通性、文件 mode
```

`--ssh` 直接用 `~/.ssh/config` 里的 Host 别名；跳板机、端口、2FA 都沿用现有配置。

## 6. 写完如何生效（工具不 reload）

推荐 systemd path unit，零侵入：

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

## 7. 真实 sshd 的端到端验证清单

在一台测试机 / 容器里按上面步骤装好后，在开发机依次执行：

```bash
# 1) 认证与 target 列表
push-env targets

# 2) 写入一个非敏感键，确认文件与权限
push-env set SMOKE_TEST           # 隐藏输入值
ssh push-env@test-host stat -c '%a %U:%G %n' /srv/app-staging/.env

# 3) 确认审计里有记录、且没有值
ssh push-env@test-host tail -n 3 /var/lib/push-env/audit.jsonl

# 4) 生成 + 回滚
push-env gen SMOKE_TOKEN --bytes 16
push-env versions
push-env rollback --to 1 --yes
push-env unset SMOKE_TEST
push-env doctor
```

注意：测试账号需要能 `ssh push-env@test-host` 才会触发 forced command；
若本机 sshd 未开启，可用容器：

```bash
docker run -d --name push-env-test -p 2222:22 \
  -v /path/to/push-env-server:/usr/local/bin/push-env-server:ro \
  linuxserver/openssh-server:latest
```

## 8. 检查表

- [ ] `push-env` 账号没有可登录 shell
- [ ] 每个开发者的 key 都带 `command=` 与 `restrict`
- [ ] `/etc/push-env/server.toml` 权限 0640，属主 root:push-env
- [ ] env 文件 0640，属组为应用组，目录有 setgid
- [ ] `push-env doctor` 无 issue
- [ ] `audit.jsonl` 中没有出现任何值
- [ ] 撤销开发者时：从 `server.toml` 删除其 `[[keys]]`，从 `authorized_keys` 删除其 key
