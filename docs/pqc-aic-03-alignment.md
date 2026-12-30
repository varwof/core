# PQC / AIC-03 alignment record (core + engine + types)

Date: 2026-12-30
Reference: `draft-wei-aic-identity-cert-03` (PQC sections: pure ML-DSA,
Composite ML-DSA, certificate size envelope, DA v2 `agentKeyBinding`,
deployment profiles `pqc-required` / `hybrid-preferred` / `legacy-classical`,
signature algorithm audit records).

This is an engineering status note for the PQC alignment work. It does not
claim conformance or production readiness.

## Current state

- `types` (uncommitted work in tree): pure ML-DSA-44/65/87 (RFC 9881),
  Composite ML-DSA (RFC 10073), PQC certificate/CSR creation and parsing,
  PKCS#8 round trip, `AlgorithmPolicy{RequirePQC}` and
  `ValidateAICPolicyWithCertificates`; PQC chain validation covers validity,
  critical extensions, BasicConstraints/keyUsage, pathLen, name constraints
  and certificate policy/constraints; generic `crypto.Signer` fallback for
  ML-DSA and Composite ML-DSA certificate signing (remote HSM path).
- `core` (uncommitted work in tree): ML-DSA/Composite key generation, PQC
  certificate issuance and chain verification, DA PQC signature verification
  (v1/v2), PQC certificate size upper limit, `pqc_policy` /
  `pqc_migration_deadline`, PQC-aware audit/AIC metadata, PQC CRL generation
  and verification, PQC OCSP response signing, CMS/PKCS#7/TSA/CAdES signing
  and verification via `internal/pqcms`, remote HSM signing options for
  RSA-PSS / raw-message PQC / Ed25519, plus production hardening tracked
  below.
- `engine` (uncommitted work in tree): PQC metadata recognition and backfill
  in `db/pqc.go`; `aic_extensions.pqc_metadata_json` (schema v2); schema v3/v4
  widen `certificates.key_algo` / `trust_anchors.key_algo` to VARCHAR(128) on
  MySQL/PostgreSQL so exact RFC 10073 Composite names are stored; migration
  and serve locks, single-process audit-chain serialization, transactional
  migrations on SQLite/PostgreSQL, PostgreSQL `sslmode=require` default.

Note: `core/go.mod` still carries local `replace` directives for
`../types` and `../engine`; these must be replaced by tagged releases before
publishing.

## Production hardening (tracked separately from AIC-03 alignment)

- [x] TLS/mTLS startup fails closed; plaintext listener restricted to public
      TSA/OCSP/CRL/health when HTTPS is configured.
- [x] HTTP server timeouts/header limits; standalone TSA/OCSP rate limiting.
- [x] API route fallback changed to default-deny; unregistered API returns
      authenticated 404; explicit rules for legacy `/api` aliases.
- [x] Audit hash-chain append serialized in-process; audit write errors logged.
- [x] OAuth DPoP replay store shared across requests with TTL pruning; OAuth
      token and AIC-JWT issuance enforce PQC policy.
- [x] RecordBuffer WAL replay fails closed without truncation; corrupt WAL
      rejected; OCSP cache hits recheck current status; cache saves atomic.
- [x] Single-active serve/API lock per database; migration lock; PG config
      wired with `sslmode=require` default.
- [x] Backup: SQLite/PG/MySQL support, optional OpenSSL encryption, config and
      key archive, pre-backup flush endpoint `POST /api/v1/admin/flush`,
      restore helper with checksum and decryption support.
- [x] PQC CRL/OCSP/CMS coverage; Remote HSM raw-message/PSS protocol support.
- [x] Release: tag `types` v0.10.0, `engine` v0.3.4, `core` v0.7.5; remove
      local `replace` directives (core uses published module versions).

## Checklist

### P0

- [x] Record PQC gap and implementation order (this file).
- [x] Engine: recognize ML-DSA / Composite ML-DSA SPKI and outer signature
      OIDs in `db/pqc.go`; authenticate backfill uses these helpers.
- [x] Engine: add unit tests for PQC metadata helpers and a real PQC
      certificate backfill integration test (`TestEngineBackfillPQCMetadata`).
- [x] Core: allow `ml-dsa-44/65/87` and Composite ML-DSA names in config key
      type validation and key generation (`ca.GenerateKey`).
- [x] Core: extract PQC key/signature metadata into `CertRecord` (instead of
      `Unknown`) using `types` helpers (`ExtractCertFields`,
      `ExtractTrustAnchorFields`).
- [x] Core: add `pqc_policy` config and library `SignConfig.PQCPolicy`;
      `pqc-required` issuance enforcement is wired into CLI issue/sign/batch/
      renew/resign/RA/autorenew/init and serve issuance paths.
- [x] Core: enforce `pqc-required` on `VerifyPath` and add
      `VerifyDelegationAuthorizationWithPolicy`; `VerifyPath` exempts the
      trust anchor self-signature but requires its subject key to be PQC.
- [x] Core: use `VerifyDelegationAuthorizationWithPolicy` in x509/JWT/AIC
      issuance verification paths; cert_issue / csr_sign audit details include
      `key_algo`, `sig_algo`, and `pqc_policy`.
- [x] Engine: add `aic_extensions.pqc_metadata_json` (schema migration v2)
      for structured DA algorithm/version/policy metadata; core audit details
      already record key/sig algorithm + pqc_policy.
- [x] Core: `AIC.AICMetadataJSON` + cert_issue audit detail includes
      `aic_meta` JSON (`da_signature_algorithm`, `da_version`, `pqc_policy`).
- [x] Core/Engine: persist `aic_extensions.pqc_metadata_json` from serve
      issuance paths via best-effort `persistAICExtension` (apiIssueCert,
      apiIssueAIC, renew, re-issue, CSR signing).
      Note: `aic-verifier` already has a `RequirePQC` profile (verified in this
      pass); core's `VerifyPath`/`VerifyDelegationAuthorizationWithPolicy`
      provide the CA-side equivalents.
- [x] Core: apply PQC certificate size envelope in `Sign`, `CreateCA`,
      `IssueSubCA`, `CrossCert`, `SignCACSR`; external CA import enforces size/PQC key parsing;
      certificate upload metadata uses PQC-aware `ExtractCertFields`.

### P1

- [x] Core: preserve AIC/DA `Version` in `AIC.Config()`, validate AIC version
      matrix in `ParseAIC`, reject unknown versions.
- [x] Core: parse RSA-PSS parameters (hash algorithm) for DA SHA-384/512 and
      fail closed on unsupported PSS hash parameters.
- [x] Engine: exact Composite names stored in `key_algo`; schema v3/v4 widen
      `certificates.key_algo` / `trust_anchors.key_algo` to VARCHAR(128) on
      MySQL/PG (SQLite is typeless); core helper updated to match.
- [x] Core: fix Ed25519 DA verification to verify raw TBS; add ECDSA/RSA
      SHA-384/512 DA verification and RSA-PSS hash parameter parsing.
- [x] Core: clarify trust-anchor rule for `pqc-required` in `VerifyPath`
      (self-signature exempt, subject key must be PQC when the anchor signs the
      path); still document in public validation text.
- [x] Core/Engine: DA signature algorithm / version / policy recorded in
      `aic_extensions.pqc_metadata_json` and cert_issue audit detail.
- [x] Engine: field-width migration for exact Composite algorithm names.
- [x] Tests: negative cases for non-empty PQC AlgorithmIdentifier parameters,
      composite tampered/partial signatures, certificate size limits, and
      legacy-classical rejecting PQC.
- [x] Core: implement `legacy-classical` rejection of PQC; under
      `hybrid-preferred`, CLI/serve issuance prefers ML-DSA-65 when the caller
      omits `key_type` (explicit caller choice is preserved); optional
      `pqc_migration_deadline` turns hybrid/legacy into `pqc-required` after
      the deadline (issuance/verification/CA creation).

### P2

- [x] `types.VerifyCertificateChain` PQC path now enforces validity,
      unhandled-critical-extension rejection, issuer basic constraints/keyCertSign,
      pathLenConstraint, RFC 5280 name constraints (DNS/URI/email/IP), and
      certificate policy/policy-constraints when policy material is present;
      `core.VerifyPath` remains the full external policy API (tests in
      `types/cert_pqc_test.go`, aic-verifier tests pass).
- [x] Configuration reference (zh/en) documents PQC key types and `pqc_policy`.
- [x] API audit view: `GET /api/v1/aic` supports `pqc_policy` and
      `da_signature_algorithm` filters; AICExtension JSON includes
      `pqc_metadata_json`.
- [x] Cross-language PQC vectors (Go/Java/.NET): `types/testdata/composite-interop.json`,
      Java and .NET copies are byte-identical (sha256 `6deb1b8c…`); Go `types`
      164/164 Java tests and 167/167 .NET tests pass. Composite ML-DSA is
      X.509-only in AIC-JWT per draft-03 (JOSE composite is not yet an RFC and
      is not enabled). Unified check script:
      `types/scripts/check-pqc-interop.sh` (hash comparison + Go/Java/.NET PQC
      test subsets).
