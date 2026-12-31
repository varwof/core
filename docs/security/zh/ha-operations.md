# 高可用与运维手册

> 版本：2026-12-31
> 配套：`deployment-hardening.md`、`audit-compliance.md`、
> `private-key-hygiene.md`

本手册记录多实例拓扑、一致性边界、故障切换、审计锚定以及密钥/TLS 轮换流程。

## 1. 部署拓扑

| 角色 | 推荐布局 | 说明 |
|------|----------|------|
| API + Web + 完整服务 | 主备（active-standby） | 每数据库仅允许一个活动实例，由 `LockKeyServe` 强制 |
| TSA（`serve tsa`） | 负载均衡后 active-active | 请求处理无状态；共享只读 signer 证书/私钥 |
| OCSP（`serve ocsp`） | 负载均衡后 active-active | 从共享数据库读取状态；缓存为节点本地 |
| CRL（`serve crl`） | active-active | 分布式续期锁每轮选一个生成者；所有节点必须共享 `crl.output_dir` |
| 数据库 | 多主机 HA 使用 PostgreSQL 或 MySQL/MariaDB | SQLite 文件锁只能协调同一主机/文件系统上的进程 |
| PostgreSQL/MySQL | 所有节点使用同一数据库 | 所有锁均为服务端 advisory lock 或 `GET_LOCK` |

完整/API 服务持有内存权威状态（engine、record buffer、吊销缓存、DPoP 重放缓存）。
不要对同一数据库同时运行两个 API/完整实例；第二个实例启动时会因
`another core API/full instance is already active for this database` 退出。
配置了 `Restart=on-failure` 的守护进程（systemd/Kubernetes）会在原活动实例退出后
自动拉起备实例完成接管。

## 2. 共享状态与一致性

| 状态 | 机制 | 多实例行为 |
|------|------|------------|
| DA nonce | `da_nonces` 表 + 启动时 engine 重建 | 共享数据库唯一约束；API/完整服务单活 |
| 续期令牌 nonce | `nonces` 表（`StoreNonce`/`ConsumeNonce`） | 共享数据库；一次性 CAS 语义 |
| 审计哈希链 | `audit_log` + `LockKeyAudit` 分布式锁 | 跨进程、跨主机串行追加 |
| CRL 编号 | `crl_number_state` + CRL 生成/续期锁 | 重启后编号单调；续期锁每轮结束即释放 |
| 吊销状态 | 共享数据库 `certificates.status` | 新 API 实例从库重建；独立 OCSP/CRL 直接读库 |
| OCSP 请求 nonce | 从请求回显到响应 | 无状态，适合 active-active |
| OCSP 响应缓存 | 节点内存或本地 `ocsp.cache_file` | 缓存文件保持节点本地；命中前重新检查数据库状态 |
| 限流 | 每进程令牌桶 | 仅节点级预算。全局上限需按副本数均分 `rate_limit.rate/burst`，或在入口/WAF 统一限流 |
| DPoP proof JTI | 进程内 5 分钟 TTL 存储 | API/完整服务单活；切换后新实例重置 5 分钟重放窗口 |

## 3. 单活 API/完整服务故障切换

1. 确认当前活动实例异常或需要主动摘除。
2. 尽可能优雅停止：`sudo systemctl stop varwof-core`（或停止容器）。
   数据库连接/进程退出时会释放 advisory/file 锁。
3. 启动备用实例：`sudo systemctl start varwof-core`；配置了
   `Restart=on-failure` 的备用进程会按 `RestartSec=3` 重试获取锁。
4. 验证：
   - `/healthz` 返回 `status: ok`，且 `db`、`tsa_signer`、`ocsp_signer`、
     `crl_status` 均为 `ok`；
   - `varwof --config /etc/varwof/core/core.json audit verify` 通过；
   - `varwof --config /etc/varwof/core/core.json audit head` 与预期链尾一致
     （或锚点检查只报告预期内的新增条目）；
   - 测试 OCSP 查询严格验签通过，CRL 文件新鲜。

`scripts/test-ha-failover.sh` 在真实 PostgreSQL 或 MariaDB 数据库上执行该
拒绝/接管流程（并验证接管后的审计、OCSP、CRL、备份和锚点）；CI 对两种后端均运行。
5. 若锁疑似未释放，检查数据库中旧会话（PostgreSQL 查看带
   `LockKeyServe` advisory key 的 `pg_locks`；MySQL 查看
   `IS_FREE_LOCK`）并终止陈旧会话；不得用同时运行两个活动 API/完整进程规避。

多主机 HA 必须使用 PostgreSQL 或 MySQL。SQLite 的 `flock` 只能协调共享同一
本地文件系统的进程，不能跨主机协调。

## 4. 多实例 TSA / OCSP / CRL

- **TSA**：在 TCP/HTTP 负载均衡后运行多个 `varwof serve tsa`。以只读方式挂载
  signer 证书与私钥；续期由配置的 renewal loop 或管理 API 完成。
- **OCSP**：针对共享数据库运行多个 `varwof serve ocsp`。每个节点可使用本地
  `ocsp.cache_file`；缓存命中前会重新查询数据库状态以反映吊销/过期。严格客户端
  验证示例：`openssl ocsp -issuer <ca.pem> -cert <leaf.pem> -url <ocsp-url>
  -resp_text`（不带 `-noverify`；委派 signer 响应需提供信任链 `-CAfile`）。
- **CRL**：只有在 `crl.output_dir` 为所有节点可见的共享文件系统或对象存储挂载时，
  才运行多个 `varwof serve crl`。`LockKeyCRLRenew` 锁保证每轮续期只有一个节点
  生成；所有节点从共享输出目录提供刷新后的文件。

## 5. 审计锚点自动化与 WORM 保留

安装辅助脚本与可选的 timer 模板：

```bash
sudo install -m 0755 deploy/varwof-audit-anchor.sh /usr/local/bin/varwof-audit-anchor
sudo install -m 0644 deploy/varwof-audit-anchor.service \
                 deploy/varwof-audit-anchor.timer /etc/systemd/system/
sudo systemctl daemon-reload
```

在 `/etc/systemd/system/varwof-audit-anchor.service`（或你的调度器）中配置：

```bash
export VARWOF_CORE_CONFIG=/etc/varwof/core/core.json
export VARWOF_AUDIT_ANCHOR_DIR=/var/lib/varwof/audit-anchors
export VARWOF_AUDIT_ANCHOR_CERT=/etc/varwof/core/admins/audit-anchor.pem
export VARWOF_AUDIT_ANCHOR_KEY=/etc/varwof/core/admins/audit-anchor-key.pem
export VARWOF_AUDIT_ANCHOR_WORM_DIR=/mnt/worm/varwof-audit  # 可选
/usr/local/bin/varwof-audit-anchor
```

脚本会校验完整审计链，写出 `audit-anchor-<UTC>.json` 及 `.p7s`、`.sha256`，
重新验证签名，比较锚点链尾与 `audit head`，按配置复制到 WORM 挂载目录，并清理超过
`VARWOF_AUDIT_ANCHOR_KEEP_DAYS`（默认 180 天）的本地副本。仅在 signer 文件和
WORM 挂载准备完成后启用 timer：

```bash
sudo systemctl enable --now varwof-audit-anchor.timer
```

建议使用专用 admin/CA 签名密钥并保持 `0600`，同时保留历史 signer 公钥证书以便
验证旧锚点。

## 6. 定期锚点/链头比对

```bash
varwof --config /etc/varwof/core/core.json audit head
varwof --config /etc/varwof/core/core.json audit anchor-verify \
  --file /var/lib/varwof/audit-anchors/<anchor>.json \
  --cert /etc/varwof/core/admins/audit-anchor.pem
```

- 将锚点 `entries`/`head_hash` 与 `audit head` 或上一个锚点比较。
  `head=current` 表示导出后无新条目；`head=advanced` 表示又有新条目追加。
- 在静默窗口或变更检查中可设置 `VARWOF_AUDIT_ANCHOR_REQUIRE_MATCH=1`，
  链头意外前进时导出失败。
- 签名失败、schema/链头不匹配或连续锚点间无法解释的不一致均属事件：
  停止写入，保留数据库/WORM 副本；确认篡改后从已验证备份恢复。

## 7. 密钥与 TLS 证书轮换

### CA 主密钥

1. 查看状态：
   `GET /api/v1/ca/{name}/rotation`（需要 `ca:info`；scoped admin 仅限其 CA）。
   确认 `needs_rotation` / `transition_active`。
2. 准备新的 CA 证书及匹配私钥 PEM；新证书必须为 CA 证书且公钥与私钥匹配。
3. 由具有 `config:write` 的 superadmin/admin 执行
   `POST /api/v1/ca/{name}/rotate`，请求体
   `{"cert":"/path/new-ca.pem","key":"/path/new-ca.key"}`（或内联
   `cert_pem`/`key_pem`）。旧 signer 保留为过渡期 legacy；当前状态可在
   `GET /api/v1/ca/{name}/rotation` 查看。
4. 在该 CA 下签发测试证书并验证链与签名，然后更新配置/备份/密钥托管记录。
   在 7 天监控告警前完成轮换；保留旧公钥证书用于验证。

### TSA signer 与 TLS 证书

- TSA signer：使用 `POST /api/v1/tsa/cert/renew` 或
  `POST /api/v1/tsa/cert/rotate`（需要 `config:write`）；TSA 子 CA 续期需要
  Root CA 批准并生成新的子 CA 证书。
- OCSP signer：将配置的 `ocsp.signer_cert`/`signer_key` 替换为由目标 CA 签发且带
  id-kp-OCSPSigning 的委派证书（或由 CA 自身签名响应），然后热重载配置
  （`SIGHUP`/配置监听会刷新 signer 缓存）或重启，并用不带 `-noverify` 的
  `openssl ocsp` 严格验签。
- API/mTLS/gateway TLS：将新的证书/私钥/链安装到配置路径，然后**重启服务**。
  `SIGHUP` 热重载会刷新策略、路由、数据库、TSA/OCSP handler、CRL loop 和
  signer 缓存，但 HTTP/TLS 监听证书只在启动时加载。用 `openssl s_client`
  和 `/healthz` 验证，并在过渡期保留旧证书。

### 审计锚点 signer

成对替换 `VARWOF_AUDIT_ANCHOR_CERT`/`KEY`，执行一次测试导出并用新证书验证；
保留旧公钥证书，使历史锚点签名仍可验证。

## 8. 恢复检查清单

1. 使用 `varwof-core-restore`（或 PG/MySQL 恢复 + `--keys-only`）恢复
   数据库/密钥/配置。
2. 启动活动 API/完整实例并等待获取 serve 锁。
3. 确认 `/healthz` 为 `status: ok` 且 `crl_status: ok`；若恢复归档早于 CRL
   有效期窗口，重新生成 CRL。
4. 执行 `audit verify`，导出新锚点并验证。
5. 抽查 OCSP good/revoked 与 TSA Granted 响应。
6. 重新确认备份与审计锚点 timer/调度器及 WORM 副本。
