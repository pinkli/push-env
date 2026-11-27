#!/usr/bin/env bash
# 本地端到端冒烟测试：不依赖真实 sshd，用假的 `ssh` 按主机名分发到不同 server 配置。
#
# 覆盖：key 生成 → 配置 → profile → set/--stdin → gen → versions → rollback
#       → group 扇出 → drift → doctor → 文件内容/权限/审计校验。
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN_DIR="$ROOT/target/debug"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

cargo build --quiet --bins

export XDG_CONFIG_HOME="$WORK/config"
export PUSH_ENV_TEST_PASSPHRASE="correct horse battery staple"
export PUSHENV_SERVER_BIN="$BIN_DIR/push-env-server"
export PUSHENV_WORK="$WORK"

# 假 ssh：最后一个参数是 profile 的 ssh_host，用来选服务器配置。
mkdir -p "$WORK/bin"
cat > "$WORK/bin/ssh" <<'EOF'
#!/bin/sh
for last do :; done
case "$last" in
  web1) config="$PUSHENV_WORK/server-web1.toml" ;;
  web2) config="$PUSHENV_WORK/server-web2.toml" ;;
  *) echo "fake-ssh: unknown host $last" >&2; exit 255 ;;
esac
exec "$PUSHENV_SERVER_BIN" --stdio --config "$config"
EOF
chmod +x "$WORK/bin/ssh"
export PATH="$WORK/bin:$PATH"

DATA1="$WORK/data1"
DATA2="$WORK/data2"
ENV1="$WORK/app1.env"
ENV2="$WORK/app2.env"

# 1. 生成密钥登记块（debug 构建用环境变量代替 tty 口令）
KEY_BLOCK="$("$BIN_DIR/push-env" key new alice)"

write_config() {
  local path="$1" data_dir="$2" env_file="$3"
  cat > "$path" <<EOF
data_dir = "$data_dir"

$KEY_BLOCK

[[targets]]
id = "app-staging"
path = "$env_file"
format = "dotenv"
mode = "0640"
allowed_keys = ["*"]
allow_read = true
keep_versions = 5
EOF
}
write_config "$WORK/server-web1.toml" "$DATA1" "$ENV1"
write_config "$WORK/server-web2.toml" "$DATA2" "$ENV2"

printf 'OLD=1\nLEGACY=keep\n' > "$ENV1"
printf 'OLD=1\nLEGACY=keep\n' > "$ENV2"

# 2. profiles + group
"$BIN_DIR/push-env" profile add web1 --ssh web1 --key alice --target app-staging
"$BIN_DIR/push-env" profile add web2 --ssh web2 --key alice --target app-staging
"$BIN_DIR/push-env" use web1
cat >> "$XDG_CONFIG_HOME/push-env/config.toml" <<'EOF'

[groups.staging]
members = ["web1", "web2"]
EOF

# 3. group 扇出：同一个值写到两台
printf 'shared-value\n' | "$BIN_DIR/push-env" set SHARED --group staging --stdin
grep -q '^SHARED=shared-value$' "$ENV1"
grep -q '^SHARED=shared-value$' "$ENV2"

# 4. group 生成：只生成一次，两台一致
"$BIN_DIR/push-env" gen TOKEN --group staging --bytes 16
TOKEN1="$(grep '^TOKEN=' "$ENV1" | cut -d= -f2-)"
TOKEN2="$(grep '^TOKEN=' "$ENV2" | cut -d= -f2-)"
test -n "$TOKEN1"
test "$TOKEN1" = "$TOKEN2"

# 5. 两台一致时 drift 通过
DRIFT_OUT="$("$BIN_DIR/push-env" drift --group staging)"
echo "$DRIFT_OUT" | grep -q 'consistent'

# 6. 只改 web1，制造漂移；--check 必须失败
printf 'postgres://user:pass@db/app\n' | "$BIN_DIR/push-env" set DATABASE_URL --stdin
"$BIN_DIR/push-env" gen JWT_SECRET --bytes 32
grep -q '^JWT_SECRET=' "$ENV1"
test "$(grep '^JWT_SECRET=' "$ENV1" | wc -l)" -eq 1
if "$BIN_DIR/push-env" drift --group staging --check >/dev/null 2>&1; then
  echo "expected drift --check to fail" >&2
  exit 1
fi
"$BIN_DIR/push-env" drift --group staging

# 7. versions + rollback（web1 rev1 = group set 之后的状态）
"$BIN_DIR/push-env" versions --target app-staging
VERSIONS="$("$BIN_DIR/push-env" versions --target app-staging)"
echo "$VERSIONS" | grep -q '^1'
"$BIN_DIR/push-env" rollback --to 1 --yes
grep -q '^LEGACY=keep$' "$ENV1"
grep -q '^SHARED=shared-value$' "$ENV1"
! grep -q '^DATABASE_URL=' "$ENV1"
! grep -q '^JWT_SECRET=' "$ENV1"
! grep -q '^TOKEN=' "$ENV1"

# 8. doctor
"$BIN_DIR/push-env" doctor

# 9. --reveal（target 必须 allow_read = true）
REVEALED="$("$BIN_DIR/push-env" gen REVEALED_KEY --bytes 8 --reveal 2>/dev/null)"
test "${#REVEALED}" -eq 11
grep -q "^REVEALED_KEY=$REVEALED$" "$ENV1"

# 10. 权限、状态、审计
MODE1="$(stat -f '%Lp' "$ENV1" 2>/dev/null || stat -c '%a' "$ENV1")"
test "$MODE1" = "640"
test "$(stat -f '%Lp' "$XDG_CONFIG_HOME/push-env/config.toml" 2>/dev/null || stat -c '%a' "$XDG_CONFIG_HOME/push-env/config.toml")" = "600"
test -f "$DATA1/state.json"
test -d "$DATA1/versions/app-staging"
test "$(ls "$DATA1/versions/app-staging" | wc -l)" -ge 1
grep -q '"action":"mutate"' "$DATA1/audit.jsonl"
grep -q '"action":"rollback"' "$DATA1/audit.jsonl"
grep -q '"result":"ok"' "$DATA1/audit.jsonl"
! grep -q 'postgres://user:pass' "$DATA1/audit.jsonl"

# 11. --json 输出可解析
"$BIN_DIR/push-env" --json keys > "$WORK/keys.json"
python3 - "$WORK/keys.json" <<'PY'
import json, sys
data = json.load(open(sys.argv[1]))
assert isinstance(data, list) and data, data
assert all("name" in item and "value_hash8" in item for item in data)
PY

echo "e2e ok"
