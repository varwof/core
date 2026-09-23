# 指标（Prometheus Metrics）

Varwof Core 通过 Prometheus 输出运行指标。端点默认关闭（`metrics_enabled=false`），开启后提供一套覆盖 HTTP 流量、证书生命周期、OCSP/TSA、内存引擎与 Go 运行时信号的指标。

- 本文档描述本仓库当前实现的指标能力与口径。
- “尚未覆盖”见文末 [未覆盖项与路线图](#未覆盖项与路线图)。

## 1. 启用与访问控制

相关配置均在 `serve` 段（见 `docs/core/zh/configuration.md`）：

| 配置项 | 默认 | 说明 |
|---|---|---|
| `metrics_enabled` | `false` | 是否启用 `/metrics` 端点。可选热重载（SIGHUP 后生效）。 |
| `metrics_addr` | `""` | 独立内部监听地址（如 `127.0.0.1:9102`）。空 = 只有主 mux 上的认证 `/metrics`。**首次启动时读取，变更需重启**。 |
| `metrics_public` | `false` | `true` = 主 mux 的 `/metrics` 无认证放行。**默认 false，要求路由权限。** 可选热重载。 |
| `metrics_token` | `""` | 所有 `/metrics` 监听器（主 mux + 独立监听器）都要求 `Authorization: Bearer <token>`，常量时间比对。默认 `""` = 不要求。可选热重载（含独立监听器）。 |

### 访问判定顺序（主 mux 上的 `/metrics`）

1. `metrics_enabled=false` → 一律 404。
2. `metrics_token` 非空 → 先要求 Bearer token，不通过即 401（在任何角色检查之前）。
3. `metrics_public=true` → 无认证放行。
4. 否则走 routes.json 的路由鉴权：`/metrics` 对应 `metrics:read` 权限，默认授予 `superadmin` / `admin` / `operator`，且 `allow_aic=false`（AI 证书不可读指标）。

独立监听器（`metrics_addr`）只要求 `metrics_token`，不参与角色体系——它是给内部 scraper 用的隔离端口；`metrics_public` 对它不生效。

### 热重载矩阵

| 项 | 热重载 | 说明 |
|---|---|---|
| `metrics_enabled` | 是 | 主 mux 每次请求读活配置；独立监听器在启动时判定，需重启。 |
| `metrics_token` | 是 | 主 mux 与独立监听器均为按请求读活配置（独立监听器的 token 是逐请求 getter）。 |
| `metrics_public` | 是 | 每次请求读活配置。 |
| `metrics_addr` | 否 | 仅启动时读取，需重启。 |

## 2. 指标一览

### 2.1 HTTP 请求

| 指标 | 类型 | 标签 | 说明 |
|---|---|---|---|
| `pki_http_requests_total` | Counter | `method`, `path`, `status` | 主 mux 上的请求计数（含 `/metrics` 自身）。429 限流也会计入。 |
| `pki_http_request_duration_seconds` | Histogram | `method`, `path` | 请求耗时（bucket 5ms–10s）。 |

`path` 标签做了**归一化**：请求路径中的十六进制序列号段会被折叠成 `{serial}`（例如
`/api/v1/cert/root/AB12CD34EF.../revoke` → `/api/v1/cert/root/{serial}/revoke`），且标签长度截断到 80。
这样真实的证书序列号（PII）永远不会进入 Prometheus 标签，标签基数也受路由空间约束而不是证书数量约束。

这些 HTTP 指标只挂在主监听器上（通过 `WrapHandlerWithMetrics` 包装）；独立 `/metrics` 监听器不记录自身的 HTTP 计数。

### 2.2 证书生命周期

| 指标 | 类型 | 标签 | 说明 |
|---|---|---|---|
| `pki_cert_issued_total` | Counter | `ca`, `profile` | 已签发证书数，按 CA 与 profile 分。 |
| `pki_cert_revoked_total` | Counter | `ca` | 已吊销证书数，按 CA 分。 |
| `pki_cert_expiring_30d` | Gauge | `ca` | 30 天内到期的有效证书数，按 CA 分。 |

**签发口径**：`pki_cert_issued_total` 在公共落库漏斗 `addCertRecord` 上计数，因此覆盖
`POST /api/v1/certs`（JSON）、`/api/v1/csr/sign`、上传、批量、异步、AIC、续期等所有经由该漏斗的签发路径。
> 例外：**跨签证书**（`/api/v1/cross-certs`）走 `ca.CrossSign` 直写数据库，**不**计入该计数（见“未覆盖项”）。

**吊销口径**：`pki_cert_revoked_total` 在 `revokeCert` / `revokeByPrincipalUid` / `revokeBySubCA` /
`revokeCertsBatch` 漏斗上计数：
- 单张吊销记录到对应的 `ca`；
- 级联（Agent-to-Agent 同一 principal 的连带吊销）与按 principal / 子 CA / 批量吊销按实际吊销张数累加；
- 混合/未知来源的批量吊销记录到 `ca=""` 标签。
- 幂等重试（目标已是 R）不会重复累加（计数的是**实际新增**吊销数）。

### 2.3 库存快照（DB 为真值）

| 指标 | 类型 | 说明 |
|---|---|---|
| `pki_active_certs` | Gauge | 当前有效（`status=V` 且未过期）证书总数。 |
| `pki_revoked_certs` | Gauge | 已吊销（`status=R`）证书总数。 |
| `pki_cas_total` | Gauge | 证书库中出现的 CA 数量。 |
| `pki_cert_expiring_30d` | GaugeVec | 同上 2.2。 |

数据来源是**证书数据库**（`certificates` 表，SQL 聚合），来源与 saved scopes 无关，独立监听器
（DB-only / CRL-only 节点）也一致。每次 `/metrics` scrape 前刷新一次，内部 15 秒节流（1000 万级大库每隔最多 4 次/min 一次 COUNT，如有压力可改为 engine 内存计数，见路线图）。

### 2.4 OCSP 与 TSA

| 指标 | 类型 | 标签 | 说明 |
|---|---|---|---|
| `pki_ocsp_responses_total` | Counter | `ca`, `status` | 已产生的 OCSP 响应，按 CA 与响应状态（`good` / `revoked` / `unknown` / `expired`）分。 |
| `pki_tsa_responses_total` | Counter | — | 成功产出的 TSA 时间戳响应数（HTTP 4xx/5xx 不计）。 |

OCSP 计数通过 OCSP handler 的 `MetricsHook` 挂钩；TSA 在 mux 分发层挂钩。

### 2.5 内存引擎（启用时）

| 指标 | 类型 | 说明 |
|---|---|---|
| `varwof_engine_certindex_size` | Gauge | 常驻内存引擎索引大小。 |
| `varwof_engine_revokedset_size` | Gauge | 内存吊销集合大小。 |
| `varwof_engine_nonceset_size` / `varwof_engine_danonceset_size` | Gauge | OCSP/DA 一次性 nonce 集合大小。 |
| `varwof_engine_subca_size` / `varwof_engine_trustanchor_size` / `varwof_engine_aic_size` | Gauge | 子 CA / 信任锚 / AIC 索引大小。 |
| `varwof_engine_pipeline_pending` | Gauge | 写流水线中待持久化记录数（监控积压）。 |
| `varwof_engine_window_evictions_total` | Counter | 窗口淘汰总数。 |
| `varwof_engine_read_hit_total` / `varwof_engine_read_miss_total` | Counter | 读命中 / 未命中（OCSP/证书查询）。 |

未启用引擎时这些指标不出现。

### 2.6 Go / 进程运行时

默认注册表自带 Go 与进程收集器，因此以下信号始终存在：
`go_goroutines`、`go_gc_duration_seconds`、`go_*`（Go runtime），`process_resident_memory_bytes`、
`process_cpu_seconds_total`、`process_*`（进程），以及 promhttp 自身的
`promhttp_metric_handler_requests_total`。

> 注：已注册但**尚无时间序列**的 Counter/Gauge 不会出现在输出里（直到第一次写入）。
> 例如全新部署下 `pki_cert_issued_total` 在没有签发记录前不会出现——这是 Prometheus 的正常行为，不是故障。

## 3. 采集拓扑

推荐两种（可同时使用）：

1. **仅主 mux**：`metrics_enabled=true`，scraper 用 Bearer token（或某角色的 basic auth）抓主端口 `/metrics`。
2. **独立隔离监听器**（首选）：再设 `metrics_addr=127.0.0.1:9102`，scraper 直连该端口，与业务端口解耦。

```jsonc
// config.json
{
  "serve": {
    "metrics_enabled": true,
    "metrics_addr": "127.0.0.1:9102",
    "metrics_token": "<scrape-token>",
    "metrics_public": false
  }
}
```

### prometheus.yml 示例

```yaml
scrape_configs:
  - job_name: varwof-core
    scrape_interval: 15s
    metrics_path: /metrics
    scheme: http
    static_configs:
      - targets: ["127.0.0.1:9102"]
    authorization:
      credentials: "<scrape-token>"   # 与 metrics_token 一致；配置了 token 时必填
```

## 4. 告警建议（recording / alerting rules）

```yaml
groups:
  - name: varwof-core
    rules:
      # 30 天内到期证书超过阈值（提前续期/通道）
      - alert: CertsExpiringSoon
        expr: sum(pki_cert_expiring_30d) > 50
        for: 1h
        labels: { severity: warning }
      # 某 CA 签发量尖峰（疑似批量误操作/授权泄漏）
      - alert: CertIssueRateSpike
        expr: rate(pki_cert_issued_total[10m]) > 10
        for: 10m
        labels: { severity: warning }
      # 引擎写流水线积压（持久化延迟风险）
      - alert: EnginePipelineBacklog
        expr: varwof_engine_pipeline_pending > 500
        for: 5m
        labels: { severity: critical }
      # 吊销异常增长
      - alert: CertRevokeRateSpike
        expr: rate(pki_cert_revoked_total[10m]) > 20
        for: 10m
        labels: { severity: warning }
      # 高延迟
      - alert: HighP99Latency
        expr: histogram_quantile(0.99, sum(rate(pki_http_request_duration_seconds_bucket[5m])) by (le, path)) > 2
        for: 10m
        labels: { severity: warning }
      - alert: CoreDown
        expr: up{job="varwof-core"} == 0
        for: 1m
        labels: { severity: critical }
```

## 5. 安全模型

- `metrics_token` 全部用**常量时间比对**；主 mux 上 token 检查先于角色/路由检查。
- 独立监听器默认不校验角色；它是内网/本机专用端口。
- **绑定到非 loopback 且未配置 `metrics_token` 时，启动会打印 `slog.Warn`**，提示未认证暴露——该端口不设限流，请勿在不信任网络上裸奔。
- 独立监听器是**明文 HTTP**：token 走明文。若必须绑跨主机地址，建议用带 TLS 的反向代理收敛（mTLS 支持见路线图）。
- routes.json 兜底：即使运营商把 `/metrics` 重新加入 `public_paths`，只要 `metrics_public=false` 就会被强制剔除（`enforceMetricsExposure`），不会静默恢复设色曝光。
- 主 mux 上的 `/metrics` 会经过限流（RateLimiter）；独立监听器不经过业务限流。

## 6. 未覆盖项与路线图

| 领域 | 现状 | 计划 |
|---|---|---|
| 跨签证书（`/api/v1/cross-certs`）| 不进入 `pki_cert_issued_total` | 在 `ca.CrossSign` 或 cross-cert API 挂钩计数 |
| 登录失败/账号锁定 | 只有状态，无指标 | 新增 `pki_login_failures_total{username?,reason}` |
| 限流拒绝 | 靠 `pki_http_requests_total{status="429"}` 间接看 | 新增独立计数器 `pki_rate_limit_rejected_total` |
| 异步 job 队列 | JobQueue 无透出 | 新增 `pki_async_job_queue_depth` / 处理耗时 |
| CRL 生成 | 无 | 新增 `pki_crl_generate_total`、`pki_crl_generate_seconds`、吊销条数 |
| DB 延迟/连接 | 无 | 新增查询耗时/连接池指标 |
| OCSP 缓存命中（core 侧）| 由 engine read_hit/miss 间接体现 | 新增 `pki_ocsp_cache_hit_total` |
| 版本信息 | 只在 HTTP 头 | 新增 `pki_build_info{version,...}` |
| per-CA active/revoked | 只有全局 gauge | 拆成 per-CA 的 active/revoked gauge |
| 独立监听器安全 | 明文 HTTP + token | 支持 mTLS / TLS（可选） |
| 超大库 inventory 成本 | 每 scrape COUNT（15s 节流） | engine 内存计数替代 DB 聚合 |
| 标签基数 | path 已折叠；`ca`/`profile` 来自配置有界 | CA 下线后清理 Vec 历史标签 |
| 示例 | 无 | 可视化仪表板 JSON（Grafana） |

## 7. 常见问题

- **为什么 `/metrics` 返回 404？** `metrics_enabled` 未开，或 `metrics_token` 校验未过被拒（401）。检查顺序：enabled → token → public → 路由权限。
- **为什么某些 `pki_*` 指标不出现？** Counter/Gauge 在首次写入前没有系列，不输出（见 2.6 注）。
- **为什么请求路径 label 里看不到序列号？** 归一化把它们折叠为 `{serial}`，防 PII 泄漏与控制基数。
- **改了 `metrics_addr` 为什么不生效？** 该字段仅启动时读取，需重启。
- **IP 如何取？** 限流与审计使用的是 `RemoteAddr`；代理后面请配置可信代理头后再暴露。