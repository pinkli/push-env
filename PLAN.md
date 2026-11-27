# push-env 设计规划 v3（SSH 传输 · Rust）

> 一句话：把密钥从「开发机的本地文件 / git / CI 变量」搬到服务器上的 env 文件里；
> CLI 通过 **SSH 通道** 调用服务器上的写入程序，**口令每次手动输入**，两端都不留任何可复用凭据。

本轮相对 v2 的变更：

| 项 | v2 | v3 |
|---|---|---|
| 传输 | HTTP(S) | **SSH（stdio）**，无监听端口、无 TLS 配置 |
| 服务形态 | 常驻 daemon | **按连接调用**，无 systemd service |
| 语言 | Go | **Rust**（cargo workspace） |
| 认证 | Basic 明文 secret，服务端存 secret | **Argon2id 派生密钥 + Ed25519 签名挑战**，服务端零秘密 |
| CLI 凭据 | config 存 secret | **不存**，每条命令手动输入口令 |
| reload | 删除 | 删除（systemd path unit 兜底） |
| target 白名单 / 原子写 | 有 | **保留**（不简化） |

---

## 1. 目标与非目标

### 目标

- 两个静态二进制：`push-env`（开发机）、`push-env-server`（服务器，被 SSH 调用）。
- CLI 向**已声明 target** 的 env 文件写 / 改 / 删键值，支持批量 apply 与多机扇出。
- 密钥值不进 argv、不进 shell history、不进 git、**不落开发机磁盘**。
- 服务器配置里**没有任何秘密**（只有公钥），配置泄漏不等于可写入。
- 写入原子、权限正确、可回滚、有审计。

### 非目标

- 不做 daemon / 端口 / TLS / reload。
- 不做动态凭证、Web UI、K8s Operator、应用 SDK。
- 不支持无人值守（CI）调用（已确认）。
- 不做跨主机事务（group 在 CLI 侧扇出）。

---

## 2. 架构

```
开发机                                    目标服务器
┌────────────────────────┐                ┌──────────────────────────────┐
│ push-env (CLI)         │   ssh (已有)   │ sshd                         │
│  ├ 读 profile (无秘密)  │ ─────────────► │  └ forced command:           │
│  ├ 读 /dev/tty 输入口令 │  stdin/stdout  │     push-env-server --stdio  │
│  └ JSON 帧协议          │ ◄───────────── │        ├ 验签                  │
└────────────────────────┘                │        ├ target 白名单         │
                                          │        ├ envfile 引擎(原子写)  │
                                          │        └ 版本快照 + 审计        │
                                          └──────────────┬───────────────┘
                                                         ▼
                                                  /srv/app/.env 0640
```

要点：

- **没有监听端口**：`push-env-server` 只在 SSH 会话内以 stdio 方式运行，会话结束即退出。
  攻击面 = sshd，防火墙、反代、证书、限流、服务守护全部消失。
- SSH 复用用户已有的 `~/.ssh/config`：跳板机、端口、密钥、2FA、known_hosts 全部免费。
- 服务器侧用 **forced command** 限制该密钥只能执行写入程序，拿不到 shell。
- 认证在应用层再做一次（第 4 节）：SSH 证明「能连上」，签名证明「你是 alice」。

---

## 3. 信任边界与一个关键前提

**应用层口令的作用只有在 forced command 下才成立。** 否则能 SSH 登录的人本来就能
`cat`/`vim` 那个 `.env`，多一层口令没有意义。所以部署必须满足：

```
# /home/push-env/.ssh/authorized_keys
command="/usr/local/bin/push-env-server --stdio",restrict,no-pty \
  ssh-ed25519 AAAA... alice@laptop
```

- 每个开发者一把 SSH key，全部映射到专用账号 `push-env`（无 shell、无 pty）。
- 身份识别不靠 SSH key（无法在 forced command 里可靠区分），靠第 4 节的签名，
  审计里的 `key` 就是由此得来。
- `push-env` 账号通过**共享组**获得 env 文件的写权限，不需要 root、不需要 sudoers。

残余风险（明确接受）：

| 风险 | 说明 |
|---|---|
| 开发机被入侵 | 键盘记录可拿到口令；这是任何手动输入方案的边界 |
| 口令强度 | 弱口令可被离线爆破（需先拿到 server.toml 且有 SSH 权限），Argon2id 抬高成本 |
| SSH key 泄漏 | 若管理员漏配 forced command，等于给了 shell；部署检查项必须包含这一条 |
| 服务器被 root 入侵 | 无解，也不在威胁模型内 |

---

## 4. 认证：挑战-响应 + 签名（服务端零秘密）

**不使用**「传输 secret 后比较」的模式。服务端只保存 `salt + Argon2 参数 + Ed25519 公钥`，
这些全是公开信息；秘密只存在于人的脑子里。

### 4.1 密钥派生

```
seed = Argon2id(passphrase, salt, m=32MiB, t=3, p=1, out=32)
sk   = Ed25519::SigningKey::from_bytes(seed)      # 确定性，不落盘
vk   = sk.verifying_key()
```

- 每条命令现场派生，进程退出即 `zeroize`。
- 同一个口令 + 同一个 salt 永远得到同一把 key，所以**不需要任何密钥文件**。

### 4.2 握手

```
C→S  {"v":1,"op":"hello","key":"alice"}
S→C  {"op":"challenge","salt":"b64","m":33554432,"t":3,"p":1,"nonce":"b64(32B)"}
C    seed = Argon2id(passphrase, salt, m,t,p)        # 本地
     proof = Sign(sk, "push-env/v1|alice|" + nonce)
C→S  {"op":"auth","proof":"b64"}
S    验签(vk, "push-env/v1|alice|"+nonce, proof)     # dalek 内部常量时间
S→C  {"ok":true,"key":"alice","targets":[...]}
```

- **nonce 每次连接随机**，一次性；重放同一 proof 无效。
- 未知 key：返回一个**随机 salt 的假 challenge**，验签必然失败，避免枚举账号。
- 失败即关闭连接，不提供重试；爆破成本由 Argon2id + SSH 连接开销共同承担。
- 握手成功后该连接即认证态，后续 op 不再重复认证。
- 协议版本 `v` 前缀进入签名上下文，防止跨协议复用。

### 4.3 为什么用签名而不是 HMAC 比较

| 方案 | 服务端存什么 | 配置泄漏后果 |
|---|---|---|
| 存 secret，逐次比较 | 明文 secret | 直接拿到口令 |
| 存 `Argon2(secret)`，收到 secret 后比较 | 口令哈希 | 需爆破，但传输中仍有明文 secret |
| 存 `Argon2(secret)`，HMAC 挑战 | **verifier** | 拿到 verifier 即可冒充（pass-the-hash） |
| **存公钥，签名挑战（本方案）** | **公钥** | **只能验证，无法冒充** |

### 4.4 密钥登记流程（不需要把口令交给管理员）

```bash
# 开发者本地执行，输入口令两次
$ push-env key new alice
# 输出一段可公开粘贴的配置块（不含任何秘密）
[[keys]]
id       = "alice"
salt     = "9Zk...=="
m        = 33554432
t        = 3
p        = 1
pubkey   = "ed25519:3fa1..."
```

把这段发给管理员，追加到服务器的 `server.toml` 即可。因为只有公钥和 salt，
走 Slack / 邮件 / MR 都安全。撤销 = 删掉该条目。

管理员也可以代为录入：`push-env-server key add alice`（本地读 tty 输入口令，不落盘）。

---

## 5. 配置

### 5.1 服务端 `/etc/push-env/server.toml`（root:push-env 0640，**无秘密**）

```toml
data_dir = "/var/lib/push-env"

[[keys]]
id     = "alice"
salt   = "9Zk...=="
m      = 33554432
t      = 3
p      = 1
pubkey = "ed25519:3fa1..."

[[targets]]
id       = "app-staging"
path     = "/srv/app-staging/.env"
format   = "dotenv"          # dotenv | systemd | shell
owner    = "app"
group    = "app"
mode     = "0640"
allowed_keys = ["*"]         # 或显式白名单
allow_read   = false         # 是否允许 get 读回明文
keep_versions = 20
```

### 5.2 CLI `~/.config/push-env/config.toml`（0600，**无秘密**）

```toml
default_profile = "work"

[profiles.work]
ssh_host       = "web1"              # 直接复用 ~/.ssh/config 的 Host 别名
key            = "alice"
default_target = "app-staging"

[profiles.staging-web2]
ssh_host       = "web2"
key            = "alice"
default_target = "app-staging"

[groups.staging]
members = ["work", "staging-web2"]
```

- 解析：`--profile` > `PUSH_ENV_PROFILE` > `default_profile` > `"default"`；
  target：命令行显式 > `profile.default_target`。
- 仓库级 `.push-env.toml`（仅指针，**可安全入库**）：

```toml
profile = "work"
target  = "app-staging"
```

---

## 6. 线协议

```
[魔数] \x00PUSHENV/1\n
[帧]*  u32 BE 长度 + JSON（单帧 ≤ 8 MiB）
```

- **魔数存在的唯一原因**：有些机器的 shell rc / MOTD 会往 stdout 打字，破坏流。
  客户端在前 8 KiB 内搜索魔数，丢弃之前的噪声；找不到则报「远端未运行 push-env-server」。
- 客户端以 `ssh -T` 启动（不分配 pty，避免 CRLF 转换）；口令从 `/dev/tty` 读，
  **不占用协议用的 stdin**。
- `stderr` 透传给用户（远端错误、审计提示）；协议错误与 SSH 错误区分（后者 exit 255）。

### 操作集

```
hello / auth
list_targets
list_keys      {target}                    → [{name, value_hash8, updated_at}]
mutate         {target, set:{K:V}, unset:[K], dry_run, expect_rev}
get            {target, key}               → 需 allow_read
versions       {target}
rollback       {target, version}
generate       {target, key, bytes, encoding, reveal:false}
```

`mutate` 响应：

```json
{"ok":true,"rev_before":41,"rev_after":42,
 "changed":{"set":["DATABASE_URL"],"unset":[]},
 "path":"/srv/app-staging/.env","warnings":[]}
```

`dry_run` 返回**脱敏 diff**（key 名 + 变更类型 + value_hash 变化），不落盘。

---

## 7. CLI

```bash
# 初始化（本地）
push-env key new alice                                  # 生成可公开分享的配置块
push-env profile add work --ssh web1 --key alice --target app-staging
push-env use work

# 日常
push-env targets
push-env keys
push-env set DATABASE_URL          # 隐藏输入值；随后手动输入口令
push-env gen JWT_SECRET --bytes 32 # 服务端生成，值不回传
push-env unset OLD_KEY
push-env import --from-file .env --dry-run
push-env diff ./local.env          # 只比 key 名与 value_hash
push-env apply --set A --set B --unset C --expect-rev 42
push-env history --limit 20
push-env rollback --to 41
push-env doctor                    # SSH 连通、forced command、验签、文件权限自检

# 多机
push-env set  --group staging DATABASE_URL
push-env drift --group staging
```

### 7.1 输入规则（严格执行）

- **值**：只接受 TTY 隐藏输入 / `--stdin` / `--from-file`（≤0600）/ 服务端生成。
  检测到 `KEY=value` 形式直接报错。
- **口令**：只从 `/dev/tty` 读，**不提供 `--secret` 参数、不读环境变量、不读文件、不落盘**。
  每条命令输入一次（Argon2 派生 + SSH 建连约 150–300ms，可接受）。
- 输出脱敏：`keys`/`diff`/`drift` 只给 key 名与 `sha256` 前 8 位。
- 全局 `--json`；退出码：`0` 成功、`1` 用户错误、`2` 认证失败、`3` 冲突、`4` 部分失败、`5` SSH/传输错误。

### 7.2 多机扇出

```bash
push-env set --group staging DATABASE_URL
```

1. 预检：逐成员建连 + 验签 + target/`expect_rev` 校验 + dry-run 渲染；任一失败默认全体不写。
2. 写入：逐成员独立原子写（默认串行，`--parallel` 可开）。
3. 不承诺跨机事务：部分失败退出码 4，打印逐成员结果与对应 `rollback` 命令。
4. 一致性靠 `drift`（比较 value_hash）；`--check` 可用于 CI 门禁。
5. `gen --group` 由 CLI 本地生成一次再扇出（保证各节点一致）；单机 `gen` 由服务端生成。

---

## 8. 写入引擎

1. **锁**：`flock` 目标锁文件（跨 SSH 会话），进程内再加 mutex。
2. **读**：`O_NOFOLLOW` 打开，拒绝 symlink；保留注释、空行、未知行与原顺序。
3. **校验**：key 匹配 `^[A-Za-z_][A-Za-z0-9_]*$`；`allowed_keys`；拒绝 `\0`；长度上限；
   `expect_rev`。
4. **渲染**：按 `format` 输出，统一转义（空格、`#`、引号、换行、`$`、反斜杠 →
   双引号 + `\n \" \\`），渲染后用自己的解析器做 round-trip 断言。
5. **原子落盘**：同目录临时文件 → 写 → `fsync` → `chmod/chown` → `rename` → `fsync(dir)`。
6. **快照**：写入后的完整内容存为 `versions/<target>/<rev_after>.env`（0600），
   即该 rev 对应的完整状态（回滚直接取用），按 `keep_versions` 轮转。
7. **审计**：追加 JSONL（含 `SSH_CONNECTION` 来源 IP），只记 key 名与操作，绝不记值。
8. **不执行任何命令**；响应回传 `path`，由 CLI 打印 reload 提示。

存储布局：

```
/var/lib/push-env/
  state.json                    # {targets:{id:{rev, updated_at, updated_by}}}
  versions/<target>/<rev>.env
  audit.jsonl
```

---

## 9. 写完如何生效

服务端不 reload。推荐 systemd path unit（零侵入、不需要给工具任何权限）：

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

CLI 写完打印：`wrote /srv/app-staging/.env (rev 42); reload: sudo systemctl reload app-staging`。

---

## 10. Rust 工程结构

```toml
# Cargo.toml
[workspace]
members = ["crates/core", "crates/cli", "crates/server"]
resolver = "2"
```

```
push-env/
├── Cargo.toml
├── rust-toolchain.toml
├── crates/
│   ├── core/      # envfile 解析/渲染、帧协议、认证、配置类型、错误码
│   ├── cli/       # bin push-env：profile、ssh 拉起、tty 口令、命令
│   └── server/    # bin push-env-server：--stdio、key/target 管理、原子写
├── deploy/
│   ├── authorized_keys.example
│   └── app-env.path
└── docs/
```

主要依赖（尽量少）：

| crate | 用途 |
|---|---|
| `clap`(derive) | 命令行 |
| `serde` / `serde_json` / `toml` | 配置与协议 |
| `argon2` | 口令派生 |
| `ed25519-dalek` | 签名/验签 |
| `rand` / `base64` / `subtle` | nonce、编码、常量时间 |
| `zeroize` | 口令/seed 及时擦除 |
| `rpassword` | 从 `/dev/tty` 隐藏输入 |
| `tempfile` | 同目录临时文件 + persist(rename) |
| `rustix` | `O_NOFOLLOW`、`flock`、`chmod/chown` |
| `sha2` | `value_hash8` |
| `time` | 时间戳 |

不使用 tokio（纯同步、无并发服务）、不使用数据库。

开发环境：机器上还没有 Rust，需要 `rustup`（`brew install rustup-init && rustup-init`），
并提交 `rust-toolchain.toml` 固定版本。

---

## 11. 里程碑

| 阶段 | 内容 | 验收 | 估时 |
|---|---|---|---|
| M0 | workspace + `core::envfile` | 解析/渲染 round-trip；`cargo fuzz` 通过（引号/换行/注释/CRLF） | 3d |
| M1 | `core::auth` + 帧协议 | 派生/签名/验签测试向量；假 challenge 不泄露账号；nonce 重放被拒 | 2d |
| M2 | server `--stdio` | `key new/add`、targets/keys/mutate、原子写+权限、锁、审计 | 3d |
| M3 | CLI | profile/group、拉 ssh、tty 口令、set/gen/unset/import/diff/drift | 3d |
| M4 | 可靠性与交付 | 快照/rollback/expect_rev、doctor、deploy 文档、真实 sshd e2e | 2d |

约 13 个工作日到可日常使用（Rust 首次搭骨架比 Go 多 1–2 天）。

---

## 12. 测试

- 单元：envfile 表格用例 + `cargo fuzz`（换行注入伪造 key、引号边界、`$` 展开）。
- 认证：固定口令/salt 的测试向量；错误 proof、过期 nonce、未知 key 均拒绝；
  日志中不得出现口令或值（grep 断言）。
- 协议：分帧/粘包/半包、魔数前噪声、超长帧。
- 集成：直接以 `stdin/stdout` 管道跑 server 二进制（不经 ssh），覆盖并发写、`expect_rev`、
  `allowed_keys`、symlink 攻击、崩溃点（write/fsync/rename 各阶段注入失败）。
- e2e：容器内起 sshd，配置 forced command，真实走一遍 ssh → 写入 → 校验权限/内容/审计。
- 二进制级自动化：debug 构建下允许 `PUSH_ENV_TEST_PASSPHRASE`（`#[cfg(debug_assertions)]`），
  **release 构建中不存在**，保证「必须手动输入」不可被脚本绕过。

---

## 13. 部署

```bash
# 服务器
useradd --system --shell /usr/sbin/nologin push-env
install -m 0755 push-env-server /usr/local/bin/
install -d -o root -g push-env -m 0750 /etc/push-env
install -d -o push-env -g push-env -m 0700 /var/lib/push-env
# server.toml: root:push-env 0640
# /home/push-env/.ssh/authorized_keys 加 forced command 条目
```

没有 systemd service、没有端口、没有防火墙变更、没有 sudoers 条目。
升级 = 替换二进制（SSH 会话天然滚动，无重启问题）。

---

## 14. 威胁模型

| 威胁 | 对策 |
|---|---|
| 任意文件写 | target 白名单；CLI 不传路径；`O_NOFOLLOW` |
| 值进 argv / history | 禁 `KEY=value`；隐藏输入 / stdin / 服务端生成 |
| 值落开发机磁盘 | 只在内存，`zeroize`；配置里只有 host/key/target |
| 服务器配置泄漏 | 只有 salt + 公钥，**无法冒充** |
| 重放 | 每次连接随机 nonce + 签名上下文 |
| 账号枚举 | 未知 key 也返回随机 salt 的假 challenge |
| 离线爆破口令 | Argon2id 32MiB/t=3；口令强度要求 ≥ 4 词 / 20 字符 |
| 传输窃听/篡改 | SSH 全权负责 |
| 日志泄漏 | 只记 key 名，错误脱敏 |
| 并发丢更新 | flock + `expect_rev` |
| 写坏文件 | 临时文件 + fsync + rename，失败保留原文件 |
| 绕过 forced command | 部署检查项；`restrict,no-pty`；`push-env-server check` 校验 authorized_keys |

---

## 15. 后续演进

- **（明确不做）CI / 无人值守**：若未来确需，加「服务密钥」模式——Ed25519 私钥文件 + 同一套签名协议，
  `--key-file`，协议本身无需改动。
- 短 TTL 的内存口令缓存（避免同一 shell 里反复输入）。
- 可选进程内 reload（配置开关）。
- 多机扇出的并行与超时策略、`drift --check` 接入 CI。
- v2 若需要 hub：复用同一套签名协议，agent 反向连接。

---

## 16. 已确认的决策

| 项 | 结论 |
|---|---|
| Argon2id 参数 | **m=32MiB、t=3、p=1**（每次派生约 50–100ms） |
| `get` 读回 | 默认关闭；按 target 开 `allow_read` |
| CI / 无人值守 | **不支持** |
| 文件权限 | **0640 + 共享组**，写入程序不需要 root |

参数随每个 key 一起登记在 `server.toml` 里，未来调参不影响已登记的 key。

---

## 17. 实现进度与下一步（2026-11-27）

### 17.1 总览

| 阶段 | 状态 | 主要交付 |
|---|---|---|
| M0 | ✅ | cargo workspace；`core::envfile` 解析/渲染/增量修改；round-trip 与混行尾处理 |
| M1 | ✅ | Argon2id(32 MiB) → Ed25519；挑战签名；魔数 + 长度前缀分帧；协议消息 |
| M2 | ✅ | `push-env-server --stdio` 握手；targets / keys / mutate；原子写；flock；快照；审计 |
| M3 | ✅ | CLI：key / profile / use / targets / keys / set / unset / import / diff |
| M4 | ✅ | gen / versions / rollback / drift / doctor；`--group` 扇出；部署文档 |

验证基线：

- `cargo test`：**97** 个测试（core 61 / server 20 / cli 16）
- `cargo clippy --all-targets -- -D warnings`、`cargo fmt --check` 通过
- `./scripts/e2e.sh`：假 `ssh` 双主机全链路通过（含 group 扇出、drift 门禁、回滚、doctor）
- `cargo build --release` 通过；release 构建中不存在测试口令入口

### 17.2 已实现清单

**CLI**：`key new`、`profile add/list/remove`、`use`、`targets`、`keys`、`set`、`unset`、
`import`、`gen`、`versions`、`rollback`、`drift`、`doctor`、`diff`，全局 `--profile` / `--json`。

**协议**：`hello / auth / targets / keys / mutate / generate / versions / rollback / inspect`。

**服务端**：target 白名单、`allowed_keys`、`expect_rev`、`allow_read`、原子写
（临时文件 → fsync → chmod → rename → fsync(dir)）、symlink 拒绝与 `O_NOFOLLOW`、
`flock` 串行化、每 rev 快照与轮转、JSONL 审计、未知 key 假 challenge。

**多机**：`--group` 用于 `set/unset/import/keys/gen`；先逐台 dry-run 预检，任一失败不写；
再逐台写并汇报；`drift` 比较 value_hash，`--check` 可作 CI 门禁。

### 17.3 与设计的偏差（均为有意决定）

1. **快照语义**：记录「写入后的完整内容」为 `<rev>.env`，`rollback` 恢复快照并产生新 rev，
   不改写历史（比「变更前快照」更适合按 rev 恢复）。
2. **配置去掉 `owner` / `group`**：仅保留 `mode`；0640 + 共享组通过目录 setgid 继承，
   写入进程不需要 root，也不需要解析用户名。
3. **`versions` / `rollback` / `diff` 不支持 `--group`**：避免一次误操作回滚整个集群；
   `keys` / `gen` / `set` / `unset` / `import` 支持。
4. **`import` 只 upsert**：不删除远端多余 key（缺少「哪些 key 由本工具管理」的记录）。
5. **`allow_read` 已生效但无 `get` 命令**：目前只用于 `gen --reveal`。
6. **审计为普通 JSONL**：无哈希链；时间 RFC3339，含来源 IP、key 名与 rev，绝不含值。
7. **测试口令 `PUSH_ENV_TEST_PASSPHRASE` 仅 debug 构建存在**：release 必须从 `/dev/tty` 输入。
8. **真实 sshd 的自动化 e2e 未接入 CI**：提供 `scripts/e2e.sh`（假 ssh）与
   `docs/server-setup.md`（真实 sshd 手工验证清单）。

### 17.4 下一步建议

**P0 · 上线前必须完成**

1. **真实 sshd 灰盒验证**：按 `docs/server-setup.md` 在一台 staging 机器走完整流程，
   重点确认 forced command 生效、目录 setgid 继承、审计无值、撤销 key 后立即失效。
   验收：`doctor` 无 issue；手工 `ssh` 到 `push-env` 账号拿不到 shell。
2. **`get` 命令（受 `allow_read` 控制 + 强制审计）**：迁移和排障时必备。
   验收：`allow_read=false` 时返回 forbidden；开启后每次读回都有审计记录。
3. **运维应急流程**：key 泄漏时「删 `[[keys]]` → 删 authorized_keys → 轮换 target 值」
   写成 runbook；审计日志转发 syslog 或集中存储。
4. **口令与参数基线**：确认目标机性能下 32 MiB/t=3 的耗时；给出口令强度要求
   （≥ 4 词 diceware）。验收：`doctor` 能提示弱口令（可选，本地检查长度）。

**P1 · 近期功能**

5. **`import --prune`**：先在 `state.json` 里记录每个 target「由本工具写过的 key 集合」，
   只允许 prune 这个集合；否则会误删应用或其它工具写入的键。
6. **`rotate` / 过期元数据**：支持 `--ttl` 记录到期时间，`keys` 输出剩余天数；
   不做自动轮换（需要应用配合重启/重读）。
7. **group 一致性增强**：`drift` 支持多数派基线；`rollback --group` 需显式确认并展示
   各主机当前 rev 与新 rev 的映射。
8. **`push-env audit`**：只读查看/过滤审计，避免每次 `ssh` 上去 `tail`。

**P2 · 架构演进**

9. **服务身份（CI）**：`--key-file` 模式，复用同一套 Ed25519 签名协议；当前明确不支持。
10. **hub + agent 反向连接**：服务端扇出与期望状态收敛，适合多机规模化和 NAT 环境。
11. **OIDC/SSO、Web UI、K8s Secret 同步**：在 hub 之上再做，不要提前引入。

**不建议做**：服务端保存口令或 secret、写入后自动 reload（交给 systemd path unit）、
在客户端缓存长期口令（除非做短 TTL 内存缓存且有明确威胁模型）。

