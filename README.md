# trae-db-recovery

本地灾难恢复工具集，用于在 TRAE / TRAE CN / TRAE SOLO CN 的 Agent 数据库损坏后，从 SQLCipher 加密的 `database.db` **副本**中恢复会话历史。

这不是“万能解密器”。密钥是每台机器独有的；本仓库帮助你：

1. 安全备份
2. 从本机运行中的 Trae 进程提取并验证 SQLCipher 原始密钥
3. 逐页解密
4. 修复断电导致的页数截断
5. 用 SQLite `.recover` 重建新库
6. 重新加密并回写

## 适用报错

```text
database disk image is malformed
recover database failed
Backup database file not found
```

## 仓库内容

```text
src/
  decrypt_trae_database.py      # 逐页解密 SQLCipher 4 数据库
  scan_trae_sqlcipher_key.c     # macOS: sudo 只读扫描 AI 进程内存并 HMAC 验证密钥
  scan_windows_trae_key.py      # Windows: 管理员权限扫描 Trae 进程内存并 HMAC 验证密钥
  scan_macos_trae_key.c         # macOS: 早期 task_for_pid 扫描器
  injected_trae_key_scanner.c   # macOS: 进程内扫描器（调试用，不推荐默认）
  export_trae_drafts.mjs        # 从 state.vscdb 导出会话草稿
scripts/
  run_trae_key_scan.sh          # macOS 一键密钥扫描入口
  run_trae_key_scan.ps1         # Windows 一键密钥扫描入口
docs/
  TRAE-SQLCipher-Database-Recovery-SOP.md
```

完整 SOP（Windows / macOS 分章、流程图、SIP 说明）：

- [docs/TRAE-SQLCipher-Database-Recovery-SOP.md](docs/TRAE-SQLCipher-Database-Recovery-SOP.md)

## 总览流程

```mermaid
flowchart TD
    A[退出 TRAE 并只读备份] --> B[旁路抢救日志/memory/草稿]
    B --> C{平台}
    C -->|Windows| D[内存扫描 ai_agent 进程]
    C -->|macOS| E[Debugging Restrictions=disabled]
    E --> F[sudo 扫描 AI 进程]
    D --> G[HMAC 验证密钥]
    F --> G
    G --> H[逐页解密]
    H --> I[修正页数截断]
    I --> J[sqlite3 .recover]
    J --> K[导入新库并 integrity_check]
    K --> L[sqlcipher_export 重新加密]
    L --> M[隔离旧库后回写]
```

## 安全原则

- **永远不要对原件原地修复。**
- 不要把密钥、root 密码、Keychain 内容提交到 Git 或发到聊天。
- 本仓库 `.gitignore` 已忽略 `*.db`、密钥文件和恢复产物。
- 这是本地灾难恢复工具，不是对第三方数据库的攻击方法。

## macOS 前置条件

密钥扫描需要能附加到进程。先检查：

```sh
csrutil status
```

必须看到：

```text
Debugging Restrictions: disabled
```

然后做无害测试：

```sh
sleep 300 &
pid=$!
sudo lldb -p "$pid" -o "process status" -o "detach" -b
kill "$pid"
```

只有附加成功后，再扫描 Trae。

## 快速开始（macOS）

### 1. 备份

```sh
SRC="$HOME/Library/Application Support/TRAE SOLO CN/ModularData/ai-agent/database.db"
BACKUP="$HOME/Desktop/TraeRecovery-$(date +%Y%m%d)"
mkdir -p "$BACKUP"
cp -c "$SRC" "$BACKUP/database.db"
shasum -a 256 "$SRC" "$BACKUP/database.db"
```

### 2. 构建扫描器

```sh
mkdir -p bin
clang -Wall -Wextra -O2 src/scan_trae_sqlcipher_key.c -o bin/scan_trae_sqlcipher_key
```

### 3. 启动原版 Trae，提取密钥

保持 Trae 运行（AI 进程存在），在真实终端执行：

```sh
./scripts/run_trae_key_scan.sh "$BACKUP/database.db" ./work/trae-sqlcipher-key.json
```

成功时会生成仅你可读的密钥文件，并打印：

```text
verified key saved to ...
```

### 4. 解密

```sh
python3 -m pip install -r requirements.txt
python3 src/decrypt_trae_database.py \
  "$BACKUP/database.db" \
  ./work/trae-sqlcipher-key.json \
  ./work/decrypted.db
```

### 5. 修正页数截断并恢复

```sh
cp -c ./work/decrypted.db ./work/decrypted-header-fixed.db
python3 - <<"PY"
import os, struct
path = "work/decrypted-header-fixed.db"
pages = os.path.getsize(path) // 4096
with open(path, "r+b") as f:
    f.seek(28)
    f.write(struct.pack(">I", pages))
print("pages", pages)
PY

sqlite3 "file:$PWD/work/decrypted-header-fixed.db?immutable=1" \
  ".recover --ignore-freelist" > ./work/recovered.sql

sqlite3 ./work/recovered-plain.db < ./work/recovered.sql
sqlite3 -readonly ./work/recovered-plain.db "PRAGMA integrity_check;"
sqlite3 -readonly ./work/recovered-plain.db \
  "SELECT 'chat_session', count(*) FROM chat_session
   UNION ALL SELECT 'history_v2', count(*) FROM history_v2
   UNION ALL SELECT 'chat_message', count(*) FROM chat_message;"
```

### 6. 重新加密

```sh
KEY=$(python3 - <<"PY"
import json
print(json.load(open("work/trae-sqlcipher-key.json"))["enc_key"])
PY
)

sqlcipher ./work/recovered-plain.db <<SQL
ATTACH DATABASE 'work/recovered-encrypted.db' AS recovered KEY "x'$KEY'";
SELECT sqlcipher_export('recovered');
DETACH DATABASE recovered;
SQL
```

### 7. 回写前

1. 完全退出 Trae
2. 备份正式目录当前 `database.db*`
3. 移走旧库（不要删除）
4. 安装 `work/recovered-encrypted.db` 为正式 `database.db`
5. **不要**带回旧 WAL/SHM
6. 启动 Trae，只验证历史会话

## 快速开始（Windows）

### 1. 备份

在 PowerShell 中：

```powershell
$src = Join-Path $env:APPDATA "Trae CN\ModularData\ai-agent\database.db"
# 若产品名不同，先搜索：
# Get-ChildItem $env:APPDATA -Recurse -Filter database.db | ? FullName -match 'ModularData.*ai-agent'
$backup = Join-Path $env:USERPROFILE ("Desktop\TraeRecovery-" + (Get-Date -Format yyyyMMdd))
New-Item -ItemType Directory -Force -Path $backup | Out-Null
Copy-Item $src (Join-Path $backup "database.db")
Get-FileHash $src -Algorithm SHA256
Get-FileHash (Join-Path $backup "database.db") -Algorithm SHA256
```

### 2. 启动 Trae 并提取密钥

1. 用**同一用户配置**启动 Trae CN / TRAE SOLO CN。
2. 以**管理员**打开 PowerShell。
3. 进入本仓库目录后执行：

```powershell
python -m pip install -r requirements.txt
.\scripts\run_trae_key_scan.ps1 -Database "$env:USERPROFILE\Desktop\TraeRecovery-YYYYMMDD\database.db" -Output .\work\trae-sqlcipher-key.json
```

或直接：

```powershell
python .\src\scan_windows_trae_key.py `
  "$env:USERPROFILE\Desktop\TraeRecovery-YYYYMMDD\database.db" `
  -o .\work\trae-sqlcipher-key.json
```

成功时会打印：

```text
verified key saved to ...
```

脚本会：

- 自动查找名称含 Trae/SOLO 的进程
- 优先扫描加载了 `ai_agent` 模块的进程
- 搜索 64 位十六进制密钥候选
- 用数据库第 1 页 HMAC-SHA512 自动验证
- 只写入验证通过的密钥

### 3. 解密 / 恢复 / 重加密

与 macOS 相同，使用：

- `src/decrypt_trae_database.py`
- `sqlite3 ... .recover --ignore-freelist`
- `sqlcipher` 的 `sqlcipher_export`

详见完整 SOP：

- [docs/TRAE-SQLCipher-Database-Recovery-SOP.md](docs/TRAE-SQLCipher-Database-Recovery-SOP.md)

常见路径：

```text
%APPDATA%\Trae CN\ModularData\ai-agent\database.db
%APPDATA%\TRAE SOLO CN\ModularData\ai-agent\database.db
%USERPROFILE%\.trae-cn\
```

## 旁路恢复（不需要密钥）

即使密钥暂时拿不到，也可以先抢救：

- 渲染日志中的消息上下文
- `.trae-cn/memory/session_memory_*.jsonl`
- `User/globalStorage/state.vscdb` 中的会话草稿

草稿导出示例：

```sh
# 按需修改脚本内路径后运行
node src/export_trae_drafts.mjs
```

## 真实案例数量级

一次断电损坏后的成功恢复结果（仅作参考）：

| 表 | 行数 |
| --- | ---: |
| chat_session | 196 |
| chat_message | 1810 |
| chat_turn | 905 |
| history_v2 | 51822 |
| agent_run | 2099 |

## 依赖

- SQLCipher 4 CLI
- SQLite 3 CLI（支持 `.recover`）
- Python 3 + pycryptodome
- macOS: clang, lldb, sudo
- Windows: Python 3.10+、管理员 PowerShell（`src/scan_windows_trae_key.py`）

## 免责声明

本项目仅用于恢复你自己设备上的本地 Trae 数据。请遵守当地法律与软件许可。作者不对数据丢失或误操作负责。

## License

MIT
