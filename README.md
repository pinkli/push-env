# push-env

[English](./README.en.md) | 中文

把密钥从「开发机的本地文件 / git / CI 变量」搬到服务器上的 env 文件里。

- `push-env`：开发者侧 CLI。通过 **SSH** 调用服务器上的写入程序，口令每条命令手动输入。
- `push-env-server`：服务器侧二进制，以 `--stdio` 被 SSH forced command 调用，只负责写 env 文件。
- 两端都不保存可复用的凭据：服务端只有 `salt + Argon2 参数 + Ed25519 公钥`，
  开发机只有 `host + key 名 + target 名`。

设计要点见下方「关键约定」；完整的内部设计文档不随仓库发布。

## 当前状态

- [x] **M0** workspace、`push-env-core::envfile`（解析/渲染/增量修改）
- [x] **M1** 认证（Argon2id 32 MiB → Ed25519 挑战签名）、魔数分帧、协议消息
- [x] **M2** 服务端：`--stdio` 握手、targets / keys / mutate、原子写、flock、快照、审计
- [x] **M3** CLI：key / profile / use / targets / keys / set / unset / import / diff
- [x] **M4** `gen`、`versions` / `rollback`、`--group` 扇出、`drift`、`doctor`

真实 sshd 的部署与验证步骤见 [docs/server-setup.md](./docs/server-setup.md)。

97 个测试 + 一个端到端脚本，全部通过：

```bash
cargo test                                     # 97 tests
cargo clippy --all-targets -- -D warnings
cargo fmt --check
./scripts/e2e.sh                               # 无 sshd 的本地全链路冒烟测试
```

## 快速体验

```bash
# 1. 开发机：生成密钥登记块（输入口令 → 输出只含公钥的 TOML）
push-env key new alice

# 2. 服务器：把输出的 [[keys]] 块追加进 /etc/push-env/server.toml，
#    再配置 [[targets]]（见 deploy/server.example.toml）

# 3. 开发机：配置连接
push-env profile add work --ssh web1 --key alice --target app-staging
push-env use work

# 4. 日常
push-env targets
push-env keys
push-env set DATABASE_URL                  # 隐藏输入值，再输入口令
echo "$VALUE" | push-env set API_KEY --stdin
push-env diff ./local.env                  # 只比 key 名与值哈希
push-env import --from-file .env --dry-run
push-env gen JWT_SECRET --bytes 32         # 服务端生成，值不回传
push-env versions
push-env rollback --to 3 --yes
push-env unset OLD_KEY

# 5. 多机（CLI 侧扇出）
push-env set SHARED --group staging --stdin
push-env gen TOKEN --group staging         # 只生成一次，各节点一致
push-env drift --group staging             # 比对各主机 key 与 value_hash
push-env drift --group staging --check     # 有漂移时非零退出（CI 门禁）
push-env doctor
```

## 开发

需要 Rust stable（`rustup`）。仓库内的 `rust-toolchain.toml` 会固定工具链。

```bash
cargo test -p push-env-core   # 只跑核心库，最快
cargo test                    # 全 workspace
cargo build --release
```

> `PUSH_ENV_TEST_PASSPHRASE` 只在 **debug** 构建中生效（`#[cfg(debug_assertions)]`），
> 供 `scripts/e2e.sh` 使用；release 构建中该分支不存在，必须从 tty 输入。

## 目录

```
crates/core     # envfile、auth、codec、framing、protocol、config schema
crates/cli      # bin push-env
crates/server   # bin push-env-server --stdio
deploy/         # server.toml 与 authorized_keys 示例
docs/           # 服务器部署与真实 sshd 验证清单
scripts/e2e.sh  # 假 ssh + 真服务端的端到端测试
```

## 关键约定

**envfile**

- 未修改的行逐字节保留，`EnvFile::parse(s).render() == s` 对任意输入成立（含混行尾）；
- 修改的行按 `Format::Dotenv | Systemd | Shell` 规范化编码，并能被自身解析回去；
- 同一 key 重复定义时，`set` 更新最后一行并删除更早的重复行。

**认证**

- 口令只在本机用于 `Argon2id(passphrase, salt)` 派生 Ed25519 私钥，**不发送、不落盘**；
- 服务端发送一次性 nonce，客户端签名 `push-env/v1|<key>|<nonce>`，服务端用公钥验签；
- 未知 key 返回随机 salt 的假 challenge，避免账号枚举。

**写入**

- 路径只来自服务端配置，CLI 只能引用 target id；
- 读取拒绝 symlink（`lstat` + `O_NOFOLLOW`），写入走临时文件 + fsync + rename + fsync(dir)；
- 同一 target 用 `flock` 串行化，`rev` 单调递增，支持 `expect_rev` 乐观锁；
- 快照记录每个 rev 的完整内容，`rollback --to <rev>` 直接恢复并产生新 rev；
- 审计只记录 key 名与 rev，**绝不记录值**。

**多机扇出（`--group`）**

- 先对每个成员做 dry-run 预检（认证、target、`expect_rev`），任一失败则一台都不写；
- 再逐台建连 + 原子写，逐台汇报；部分失败退出码 4，并列出失败成员；
- 不承诺跨机事务，一致性用 `drift`（比较 value_hash）检查；
- `gen --group` 由 CLI 本地生成一次再扇出，保证各节点值一致。

**配置优先级**

- profile：`--profile` > `PUSH_ENV_PROFILE` > 仓库 `.push-env.toml` > `default_profile`；
- target：`--target` > 仓库 `.push-env.toml` > `profile.default_target`；
- 仓库级的 `.push-env.toml` 只含指针（profile / target），可以安全提交。
