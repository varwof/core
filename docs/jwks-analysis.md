# JWKS / AIC-JWT / OIDC 实现现状盘点

> 记录于 2026-09（死代码扫描之后）。配套设计文档：`docs/aic-jwt-coexistence-design.md`（L0–L4 规划）。

## 0. 一句话架构

**一个信任根，双载体**：每个配置 CA 的同一把私钥同时签发 X.509 AIC 证书与 AIC-JWT（JWS）。
统一绑定约定：`kid = base64url(SHA-256(SPKI))` 取自 CA 证书。

- JWKS 端点（core 对外发布）与 AIC-JWT 验证器（core 内部消费）**锚定同一批磁盘 CA 证书**——这就是"一个信任根"的字面含义。
- `iss`/`aud` 常量统一为 `varwof-core`：`cmd/pki/aicjwt.go:23`（AIC-JWT）与 `internal/serve/oauth.go:26`（OAuth）故意一致。

---

## 1. JWKS 密钥从哪来

**唯一来源**：磁盘上的 CA 证书（`ca.LoadSigner(caCfg.Cert, caCfg.Key, password)`）。core 不自主生成 JWK。

### `internal/ca/jwks.go`（58 行，纯 re-export 垫片）

| 成员 | 导出 | 非测试引用 | 状态 |
|---|---|---|---|
| `type JWK = aicjwt.JWK` | ✅ | 无 | **死**（零引用） |
| `type JWKS = aicjwt.JWKS` | ✅ | 仅 `serve/jwks_test.go` | 测试用 |
| `SPKISHA256(cert)` | ✅ | `serve/oauth.go:53`、`cmd/pki/aicjwt.go:116` | **活** |
| `CertToJWK(cert)` | ✅ | 无（生产走 `aicjwt.CertToJWK`） | 休眠 |
| `BuildJWKS(certs)` | ✅ | 无（生产走 `aicjwt.BuildJWKSJSON`） | **死** |
| `BuildJWKSJSON(certs)` | ✅ | `serve/jwks.go:39`（端点） | **活** |
| `JWSToAlg(pub)` | ✅ | `serve/oauth.go:49` | **活** |
| `jwtAlgFromSigner(s)` | ❌ | 无 | **死**（重构前遗留，与 `JWSToAlg` 重复） |

真实精度在外部模块 `github.com/varwof/types`（`aicjwt` 包，v0.6.0）：
`certjwk.go`（CertToJWK / JWKS / BuildJWKS(J、)JSON / AlgForPublicKey）、
`keyhash.go`（JWK / SPKIHash / JWKThumbprint / PublicKeyToJWK / JWKToPublic / KeyHashOf）。

---

## 2. 活跃能力（production 里真在用的）

| 能力 | 实现 | 说明 |
|---|---|---|
| **JWKS 发布端点** | `internal/serve/jwks.go` `serveJWKS` | `GET /.well-known/jwks.json`，遍历全部配置 CA 派生 JWK，`Cache-Control: public, max-age=3600`，构建失败则 500（fail-closed） |
| | 路由：`mux.go:1252-1253`（`serveByPath`），经 `ServeHTTP` 公开放行（`mux.go:1087-1091`），NewFull/NewPublic 都覆盖 | 无认证放行（设计如此） |
| **AIC-JWT 签发** | `internal/ca/jwtissue.go` `SignJWT` | `typ: aic+jwt`，kid=SPKIHash，`cnf.jkt`=RFC 7638 拇指纹（必填），授权模式 sub=AgentId / 代表模式 sub=PrincipalUID 且内嵌 DA；alg 由 `AlgForPublicKey` 派生 |
| **AIC-JWT 验证（core 自验）** | `cmd/pki/aicjwt.go` `buildAICJWTResolver` | **不走 HTTP**：用配置 CA 的 `SPKISHA256` 建 `kid→key` 映射（`caJWTIssuerKeys`，等价于本地 JWKS 消费），`Validate(...)`；mTLS 双载体一致性校验（证书 JWK 拇指纹必须等于 token 的 `cnf.jkt`）；代表模式拒绝 |
| **Provisioner 接线** | `internal/provisioner/aicjwt.go` | `AICJWTProvisioner` + `SetAICJWTResolver/getAICJWTResolver`（atomic，M23 热重载安全）；`cmd/pki/serve.go:870-873` 注册、`:1117` 重载安装 |
| **OAuth AS（L3）** | `internal/serve/oauth.go` + `oauth_ref.go` | `POST /oauth/token`：RFC 8693 x509→JWT、RFC 7523 JWT bearer（`client_assertion`）、RFC 9068 access token（`cnf.jkt` 绑定）；DPoP RFC 9449 参考 |
| **RBAC 消费** | `internal/serve/rbac.go` `authFromAICJWT`/`aicjwtPrincipalUID` | PrincipalUid→DB 用户；权限全部来自 token capabilities，无 capabilities 则 fail-closed 空权限 |

嵌入式默认路由 `internal/serve/routes_default.json:18-19` 已把 `/.well-known/jwks.json` 和 `/oauth/token` 列入 `public_paths`。

---

## 3. 死代码清单（JWKS 相关）

| 位置 | 内容 | 死因 |
|---|---|---|
| `internal/ca/jwks.go` | `CertToJWK` / `BuildJWKS` / `jwtAlgFromSigner` / `type JWK` | 生产直接调 `aicjwt.*`；仅测试用包装器 |
| **`internal/provisioner/oidc.go`（整文件）** | 外部 IdP JWT 验证器：自动拉远程 JWKS（5min TTL 缓存，`OIDCConfig.JWKSEndpoint` 默认 `IssuerURL+"/.well-known/jwks.json"`）、纯标准库 RSA/ECDSA、fail-closed alg/iss/aud、nbf+leeway | 从未注册进 provisioner 链（仅 MTLS/Token/AICJWT 三个）；`internal/config.go` 无任何 oidc 配置字段 → 不可能启用 |

`oidc.go` 内含：`OIDCProvisioner{Name,Type,Authenticate}`、`verifyJWT`、`expectedHash`、`verifyRSASignature`、`verifyECDSASignature`、`claimValue`、`jwksCache`、`jwkKey`/`jwksResponse`（JWKS JSON 形状）。有完整测试（`provisioner_test.go` 6 例 + `oidc_extra_test.go`）。

---

## 4. 潜在问题（现状）

1. ✅ **已修（2026-09）**：~~JWKS 端点无服务端缓存：每次请求都 `ca.LoadSigner` 读磁盘重建。~~ 现已加缓存：缓存键 = 配置 CA 集合 + 各 CA cert/key 文件的 size+mtime，任一 CA 证书/密钥文件变化即失效；命中时不再读盘（`internal/serve/jwks.go`：`jwksCacheKey`/`fileState`，`Server` 增 `jwksMu`/`jwksEntry`）。`Cache-Control: max-age=3600` 仅作用于下游。
2. ✅ **已修（2026-09）**：~~repo 根 `routes.json` 与嵌入默认不同步：根文件 `public_paths` 缺少 `/.well-known/jwks.json` 与 `/oauth/token`（且把 `/api/v1/dns-query` 列入 public、规则集更旧），部署指向它时 JWKS/OAuth 端点丢失公开放行。~~ 根 `routes.json` 已与 `internal/serve/routes_default.json` 完全同步（字节一致）。⚠ 请部署侧确认 `routes_file`/同目录 `routes.json` 已替换为最新版。
3. **已核实非 Bug，保持现状**：~~发布范围 = 全部配置 CA。~~ 深入核对后确认行为正确：AIC-JWT 验证器 `caJWTIssuerKeys`（`cmd/pki/aicjwt.go:105`）同样接受**所有**配置 CA 的 key（kid=证书 SPKI hash），JWKS 发布全 CA 与该验证口径一致——外部验证者能验证任意 CA 签发的 token。若收窄为只发默认 CA（oauthIssuer 口径），非默认 CA 签发的 AIC-JWT 将无法被外部验证。无单 CA "仅 X.509" 场景时不存在干扰；如未来引入"仅签发 JWT 的 CA"概念配置，再按需收窄。

---

## 5. 死代码如何"用上"（真正有用才做）

### 5.1 最有价值的挂接点：外部 IdP 接受（OIDC provisioner 接线）

让 core 同时接受「自己签的 AIC-JWT」+「外部 IdP 签的 JWT」，实现多信任根共存：

1. `internal/config.go`：加 `oidc` 配置段（`endpoint`/`issuer`/`client_id`/`claim_mapping`/`role_override` 等）+ Merge 合并。
2. `cmd/pki/serve.go:870-873`：按配置决定是否把 `NewOIDCProvisioner(cfg)` 追加进 provisioner 链。
3. `internal/config.go` 的配置模板/`cmd/pki/config.go` 文档同步。

前置检查：provisioner 链执行顺序（先 AIC-JWT 再 OIDC？）、`AuthResult` 类型能否承载外部身份。

### 5.2 小清理（先评估再用）

- `ca.CertToJWK`/`ca.BuildJWKS`：收敛所有调用方到 `aicjwt.*`（或保留为公共别名）后删除。
- `jwtAlgFromSigner`：已被 `JWSToAlg` 取代，直接删。

### 5.3 纯粹的运维增益（与死代码无关，但记录在案）

- ⚠ **部署侧待办**：将部署目录下的 `routes.json` 替换为最新版（与嵌入默认字节一致），否则 JWKS/OAuth 公开放行丢失。
- JWKS 服务端缓存已实现（见 §4.1）；如 CA 数量继续增长，可考虑按 CA 证书 mtime 缓存更细粒度。

---

## 6. 参考文件索引

- `internal/ca/jwks.go` — re-export 垫片（活 3 + 死 3 + 测试用 1）
- `internal/ca/jwtissue.go` — AIC-JWT 签发（活）
- `internal/serve/jwks.go` — JWKS 端点（活）
- `internal/serve/oauth.go` / `oauth_ref.go` — OAuth AS（活）
- `internal/serve/rbac.go` — AIC-JWT RBAC 消费（活）
- `internal/provisioner/aicjwt.go` — AIC-JWT provisioner（活）
- `internal/provisioner/oidc.go` — 外部 OIDC provisioner（死，目标接线对象）
- `cmd/pki/aicjwt.go` — `buildAICJWTResolver`/`caJWTIssuerKeys`（活）
- `cmd/pki/serve.go:870-873,1117` — provisioner 注册 + 重载（活）
- `internal/serve/routes_default.json` — 嵌入公共路由（含 jwks+oauth）
- `routes.json` — repo 根路由文件（与嵌入默认**不同步**）
- `docs/aic-jwt-coexistence-design.md` — L0–L4 规划
- 外部：`github.com/varwof/types`（`aicjwt` 包）— JWK/JWKS/JWT 引擎