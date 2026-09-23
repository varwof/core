# Varwof PKI

> ⚠️ **Technical Preview** — Core cryptographic primitives verified for OpenSSL interoperability; RFC compliance ongoing.
> **Not for production use.** APIs and features may change before official release.

[![License](https://img.shields.io/badge/license-AGPL%203.0-blue.svg)](LICENSE)
[![Go Version](https://img.shields.io/badge/go-1.26-blue)](https://go.dev)
[![Go Reference](https://pkg.go.dev/badge/github.com/varwof/core)](https://pkg.go.dev/github.com/varwof/core)
[![Build](https://img.shields.io/badge/build-passing-brightgreen)](https://github.com/varwof/core/actions)

**Single binary, pure Go, private CA up in one minute.**

[中文](README_CN.md)

> **Pure Go**: all features implemented in pure Go, no external dependencies.
> **System Requirements**: none. Just a single Go-compiled binary.
> **Target Users**: individual developers, small teams, K8s dev clusters.

**Language**: Go 1.26 — **Database**: SQLite (recommended, pure Go)

---

## Features

| Category | Capabilities |
|----------|-------------|
| **CA** | init-ca (root/sub), ca-list, ca-info, sub-ca create |
| **Issue** | CSR or auto keygen, 9 profiles, batch CSV, renew |
| **Revoke** | CLI revocation, OCSP real-time, CRL generation |
| **TSA** | RFC 3161 timestamp |
| **OCSP** | RFC 6960 responder |
| **Code sign** | PKCS#7 detached/embedded, CAdES-T, verify |
| **Cross-cert** | Cross-certificate issue/list/revoke |
| **Trust bridge** | Cross-sign CA, federate trust anchors |
| **Multi-DB** | SQLite (recommended), PostgreSQL, MySQL/MariaDB |
| **RBAC** | Users (4 roles), API tokens, audit log |
| **REST API** | JSON API for all operations |
| **Health** | `/healthz`, `/readyz` endpoints |

## Performance

| Metric | Result |
|---|---|
| Signing throughput | ~11,000 req/s (signing-bound ceiling) |
| Enterprise workload | 833 AIC/s sustained, p99 **5 ms**, ~800 MB stable RAM, no backpressure, no 503 |

Full benchmark reports: [Bench & Test](docs/bench/README.md).

## Quick Start

```bash
go build -o /usr/local/bin/varwof ./cmd/pki/

varwof init-ca --name root --profile root-ca --out-dir /etc/varwof/core/root
varwof init-ca --name issuing --profile sub-ca \
  --parent root --parent-key /etc/varwof/core/root/private/ca.key

varwof serve

varwof issue --cn server.example.com \
  --san "DNS:server.example.com,IP:10.0.0.1" \
  --profile tls-server --out-dir /etc/varwof/core/certs
```

## Installation

```bash
go build -o /usr/local/bin/varwof ./cmd/pki/
```

## Deployment (systemd)

`deploy/varwof-core.service` is a ready-to-use unit. It assumes the PKI tree
lives in `/etc/varwof/core` and that the service runs as the `varwof` user.

```bash
go build -o /usr/local/bin/varwof ./cmd/pki

sudo useradd --system --home /etc/varwof --shell /usr/sbin/nologin varwof   # if missing
sudo mkdir -p /etc/varwof/core
sudo varwof init-full --out-dir /etc/varwof/core \
    --root "Varwof Root CA" --org Varwof --domain example.com \
    --capability-schemes /path/to/capability/data
sudo chown -R varwof:varwof /etc/varwof

sudo install -m 0644 deploy/varwof-core.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now varwof-core
```

`init-full` writes the whole tree, including the configuration file
`/etc/varwof/core/core.json` (named after the component, like
`/etc/nginx/nginx.conf`) and `authz.json`. It also:

- opens HTTP on `:8443` and mTLS on `:4433` — both unprivileged, so the service
  never needs root or `CAP_NET_BIND_SERVICE`;
- pins `tls_client_ca` to the management CA, so the HTTPS listener actually
  verifies client certificates;
- writes `tls/api/certs/api-chain.pem` (leaf + issuing CA) and points
  `tls_cert` at it, so a client that trusts only the root can verify the server;
- installs the capability data tree and sets `capability_schemes` when
  `--capability-schemes` is given. Without it, registration validation stays
  disabled and the service logs a warning at startup.

Configuration is discovered in this order: `./core.json`,
`~/.config/varwof/core.json`, `/etc/varwof/core/core.json`. The previous name
`pki.json` is still accepted in each of those locations.

`deploy/varwof-core-backup.{service,timer}` run a daily database backup:

```bash
sudo install -m 0755 deploy/varwof-core-backup.sh /usr/local/bin/varwof-core-backup
sudo install -m 0644 deploy/varwof-core-backup.service \
                 deploy/varwof-core-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now varwof-core-backup.timer
```

Backups land in `/var/lib/varwof/backups` and are pruned after 90 days.


## Architecture

```mermaid
graph TB
    subgraph varwof["varwof Ecosystem"]
        core["core<br/>PKI CA<br/>:4430/:4433"]
        tcp["gateway-tcp<br/>TCP L4"]
        http["gateway-http<br/>HTTP L7"]
        udp["gateway-udp<br/>UDP L3"]
        gwcore["gateway-core<br/>Security Engine"]
        client["client<br/>CLI"]
        types["types<br/>Shared Types"]
        reg["register<br/>Capability Registry"]
        eng["engine<br/>In-Memory"]
    end
    client -->|mTLS| core
    tcp --> gwcore
    http --> gwcore
    udp --> gwcore
    gwcore -->|mTLS API| core
    core --> eng
    core --> types
    core --> reg
```

## Documentation

| Document | EN | CN |
|---|---|---|
| Quick Start | [`docs/core/en/quickstart.md`](docs/core/en/quickstart.md) | [`docs/core/zh/quickstart.md`](docs/core/zh/quickstart.md) |
| Configuration | [`docs/core/en/configuration.md`](docs/core/en/configuration.md) | [`docs/core/zh/configuration.md`](docs/core/zh/configuration.md) |
| Deployment | [`docs/core/en/deployment.md`](docs/core/en/deployment.md) | [`docs/core/zh/deployment.md`](docs/core/zh/deployment.md) |
| Commands | [`docs/core/en/commands.md`](docs/core/en/commands.md) | [`docs/core/zh/commands.md`](docs/core/zh/commands.md) |
| API Reference | [`docs/core/en/api.md`](docs/core/en/api.md) | [`docs/core/zh/api.md`](docs/core/zh/api.md) |
| Metrics | [`docs/core/en/metrics.md`](docs/core/en/metrics.md) | [`docs/core/zh/metrics.md`](docs/core/zh/metrics.md) |
| OpenAPI Spec | [`docs/openapi.yaml`](docs/openapi.yaml) | — |
| Bench & Performance | [`docs/bench/README.md`](docs/bench/README.md) | [`docs/bench/README_CN.md`](docs/bench/README_CN.md) |

core is the **core CA engine** of the varwof ecosystem, providing complete PKI lifecycle management. This project is a member of the [Open Invention Network](https://openinventionnetwork.com/).

## License & Commercial Use

`varwof-core` is licensed under [AGPL-3.0](LICENSE). Organizations that cannot adopt AGPL may request a **commercial license**.

Varwof is an independent personal project. During the ecosystem-building period (target 1–2 years), the commercial license is **free and granted annually** (one-year terms, fee 0; renewal is decided by Varwof, free renewals during the free period). Use is unrestricted: unlimited instances, users, and issuance; embedding in products and SaaS is allowed. If fees are introduced, licensees receive 6 months' notice and may fall back to AGPL-3.0. **Not offered in the EU/EEA/UK/Switzerland.** The software is provided 'as is' without warranties of any kind; use is at your own risk.

Contact: **pki@varwof.com** | https://varwof.com

## Links

| | |
|---|---|
| Homepage | https://varwof.com |
| Community | https://varwof.org |
| IETF Draft | [draft-wei-aic-identity-cert](https://datatracker.ietf.org/doc/draft-wei-aic-identity-cert/) |
| License | AGPL-3.0 / Commercial |
| Member | [Open Invention Network](https://openinventionnetwork.com/) |

## Community

Questions, feedback, and port status: [AIC Discussions](https://github.com/varwof/aic-jwt/discussions)
