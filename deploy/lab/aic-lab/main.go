// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

// Command aic-lab issues the db-gateway deployment lab's certificates and
// AIC-JWT from a sub-CA under the real varwof root. It is an archived lab
// tool, not a product command.
//
// Usage: aic-lab <sub-ca-cert.pem> <sub-ca-key.pem> <out-dir>
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/varwof/core/internal/ca"
)

const (
	scheme   = "std/database-v1"
	caName   = "Varwof DB-Gateway Test CA"
	realm    = "varwof.com"
	operator = "dbgw-operator"
	agentID  = "dbgw-agent"

	readGrant = `{"tables":["customers","orders"],` +
		`"columns":{"customers":["id","name","email"],"orders":["id","amount"]},` +
		`"filter_columns":{"customers":["tenant_id"],"orders":["tenant_id"]},` +
		`"row_filter":{"customers":{"column":"tenant_id","op":"=","value":"org-a"},` +
		`"orders":{"column":"tenant_id","op":"=","value":"org-a"}},` +
		`"limit":{"max":500}}`
)

func die(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "aic-lab:", err)
		os.Exit(1)
	}
}

func loadCert(path string) *x509.Certificate {
	b, err := os.ReadFile(path)
	die(err)
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			break
		}
		if blk.Type == "CERTIFICATE" {
			c, err := x509.ParseCertificate(blk.Bytes)
			die(err)
			return c
		}
	}
	die(fmt.Errorf("%s: no CERTIFICATE block", path))
	return nil
}

func loadKey(path string) *ecdsa.PrivateKey {
	b, err := os.ReadFile(path)
	die(err)
	blk, _ := pem.Decode(b)
	if blk == nil {
		die(fmt.Errorf("%s: not PEM", path))
	}
	k, err := x509.ParsePKCS8PrivateKey(blk.Bytes)
	if err != nil {
		ek, err2 := x509.ParseECPrivateKey(blk.Bytes)
		die(err2)
		return ek
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		die(fmt.Errorf("%s: not an ECDSA key", path))
	}
	return ec
}

func genKey() *ecdsa.PrivateKey {
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	die(err)
	return k
}

func writeCert(path string, der []byte) {
	die(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
}

func writeKey(path string, k *ecdsa.PrivateKey) {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	die(err)
	die(os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
}

// sign issues one certificate with the given profile.
func sign(caCert *x509.Certificate, caKey *ecdsa.PrivateKey, prof ca.Profile,
	cn string, ou []string, sans []string, extraEKU []string,
	key *ecdsa.PrivateKey, aic *ca.AICConfig) *x509.Certificate {
	sc := &ca.SignConfig{
		SkipDB:        true,
		CAKey:         caKey,
		CACert:        caCert,
		CAName:        caName,
		SubjectPubKey: &key.PublicKey,
		Profile:       prof,
		CommonName:    cn,
		SANs:          sans,
		ExtraEKUOIDs:  extraEKU,
		Validity:      24 * time.Hour,
		// agent-proxy defaults to a 1h hard cap (spec ≤24h).  Relax it to the
		// 24h upper bound so a lab run is not invalidated after an hour.
		MaxAgentProxyValidity: 24 * time.Hour,
		KeyType:               "ecdsa-p256",
		Hash:                  "sha256",
		DefaultCountry:        "CN",
		DefaultOrg:            "Varwof",
		AIC:                   aic,
		// Lab fixtures carry a placeholder DelegationAuthorization with no
		// principal signature to verify; the DA signature check is not the
		// object of these runs.
		DelegationAlreadyVerified: true,
	}
	if len(ou) > 0 {
		sc.Subject = &pkix.Name{CommonName: cn, OrganizationalUnit: ou}
	}
	res, err := ca.Sign(sc)
	die(err)
	return res.Cert
}

func main() {
	if len(os.Args) != 4 {
		die(fmt.Errorf("usage: aic-lab <ca-cert.pem> <ca-key.pem> <out-dir>"))
	}
	caCertPath, caKeyPath, out := os.Args[1], os.Args[2], os.Args[3]
	die(os.MkdirAll(out, 0o755))

	caCert := loadCert(caCertPath)
	caKey := loadKey(caKeyPath)

	// user (operator) certificate — the principal identity.
	userKey := genKey()
	userCert := sign(caCert, caKey, ca.ProfileTLSClient, operator, nil, nil, nil, userKey, nil)
	pu := ca.MakePrincipalUidFromCert(realm, operator, userCert)

	// agent key + AIC certificate.
	agentKey := genKey()
	aic := &ca.AICConfig{
		AgentId:        agentID,
		PrincipalUid:   pu,
		DelegationMode: ca.DelegationAuthorized,
		// Authorized-mode issuance still requires the DA structure; it is not
		// signature-verified here because SignConfig.UserCert is left nil.
		DelegationAuthorization: &ca.DelegationAuthorization{
			Reason:             ca.Reason{ReasonCode: "INITIAL", Description: "db-gateway lab"},
			Nonce:              make([]byte, 32),
			Timestamp:          time.Now().Add(-time.Minute),
			RequestedLifetime:  3600,
			SignatureAlgorithm: ca.AlgorithmIdentifier{Algorithm: ca.OIDSigECDSAWithSHA256},
			SignatureValue:     []byte{0x00},
		},
		Capabilities: []ca.Capability{
			{SchemeId: scheme, CapabilityId: "query:SELECT"},
			{SchemeId: scheme, CapabilityId: "query:INSERT"},
			{SchemeId: scheme, CapabilityId: "query:UPDATE"},
			{SchemeId: scheme, CapabilityId: "query:DELETE"},
		},
	}
	aicCert := sign(caCert, caKey, ca.ProfileAgentProxy, agentID, []string{"gateway:agent"},
		[]string{"DNS:" + agentID}, nil, agentKey, aic)

	// Token variants the gateway matrix exercises. All are signed by the sub-CA
	// key and bind cnf.jkt to the one agent key (the caller presents agent.crt).
	mint := func(agent string, caps []ca.Capability, cons []ca.Capability) string {
		cfg := &ca.AICConfig{
			AgentId: agent, PrincipalUid: pu, DelegationMode: ca.DelegationAuthorized,
			DelegationAuthorization:  aic.DelegationAuthorization,
			Capabilities:             caps,
			AuthorizationConstraints: cons,
		}
		r, err := ca.SignJWT(&ca.SignConfig{
			SkipDB: true, CAKey: caKey, CACert: caCert, CAName: caName,
			SubjectPubKey: &agentKey.PublicKey, Validity: 24 * time.Hour, AIC: cfg,
			// The lab AIC carries a placeholder DA with no principal signature.
			DelegationAlreadyVerified: true,
		}, ca.JWTSignOptions{Issuer: "varwof-core", Audience: []string{"varwof-core"}})
		die(err)
		return r.Token
	}
	cap1 := func(id, params string) ca.Capability {
		c := ca.Capability{SchemeId: scheme, CapabilityId: id}
		if params != "" {
			c.Parameters = []byte(params)
		}
		return c
	}
	con1 := func(id, params string) ca.Capability {
		return ca.Capability{SchemeId: "varwof/constraint-v1", CapabilityId: id, Parameters: []byte(params)}
	}
	read := []ca.Capability{cap1("query:SELECT", readGrant)}
	type tokOut struct {
		name, agent string
		caps, cons  []ca.Capability
	}
	for _, tv := range []tokOut{
		{"read-scoped", "agent-01", read, nil},
		{"writer", "agent-02", []ca.Capability{
			cap1("query:INSERT", `{"tables":["orders"],"columns":{"orders":["id","amount","tenant_id"]}}`),
			cap1("query:UPDATE", `{"tables":["orders"],"columns":{"orders":["status"]},"filter_columns":{"orders":["tenant_id"]},"row_filter":{"orders":{"column":"tenant_id","op":"=","value":"org-a"}}}`),
			cap1("query:DELETE", `{"tables":["sessions"],"row_filter":{"sessions":{"column":"tenant_id","op":"=","value":"org-a"}}}`),
			cap1("query:EXECUTE", `{"procedures":["sp_reconcile"]}`),
			cap1("admin:DDL", `{"operations":["create","alter"],"tables":["staging"]}`),
			cap1("admin:TRUNCATE", `{"tables":["staging_import"]}`),
		}, nil},
		{"capped", "agent-04", read, []ca.Capability{
			con1("max_rows", "10"),
			con1("time", `{"window":[{"start":"00:00","end":"23:59"}]}`),
		}},
		{"loopback-only", "agent-05", read, []ca.Capability{
			con1("network", `{"cidr":["127.0.0.1/32","::1/128"]}`),
		}},
		{"out-of-hours", "agent-06", read, []ca.Capability{
			con1("time", `{"window":[{"start":"03:00","end":"03:01"}]}`),
		}},
		{"unconstrained", "agent-03", []ca.Capability{
			cap1("query:SELECT", ""),
		}, nil},
	} {
		die(os.WriteFile(filepath.Join(out, tv.name+".token"), []byte(mint(tv.agent, tv.caps, tv.cons)), 0o644))
	}

	// A legacy alias for the first token (used by the smoke run).
	jres, err := ca.SignJWT(&ca.SignConfig{
		SkipDB: true, CAKey: caKey, CACert: caCert, CAName: caName,
		SubjectPubKey: &agentKey.PublicKey, Validity: 24 * time.Hour, AIC: aic,
	}, ca.JWTSignOptions{Issuer: "varwof-core", Audience: []string{"varwof-core"}})
	die(err)

	// TLS server cert (SAN for the Pi).
	tlsKey := genKey()
	tlsCert := sign(caCert, caKey, ca.ProfileTLSServer, "RP5", nil,
		[]string{"DNS:RP5", "DNS:localhost", "IP:127.0.0.1", "IP:192.168.1.236"}, nil, tlsKey, nil)

	// rule-signing cert: an agent-proxy AIC cert (so it carries the AIC extension
	// the gateway's publication boundary reads) granted exactly the rule set,
	// plus the codeSigning EKU the rule-trust gate requires.  The grant params
	// equal the generated rule params, so the rule sits inside the grant.
	ruleCaps := []ca.Capability{
		cap1("query:SELECT", `{"tables":["customers","orders"],"columns":{"customers":["id","name"],"orders":["id","amount"]}}`),
		cap1("query:INSERT", `{"tables":["customers","orders"],"columns":{"customers":["id","name"],"orders":["id","amount","tenant_id"]}}`),
		cap1("query:UPDATE", `{"tables":["customers","orders"],"columns":{"customers":["id","name"],"orders":["status"]},"filter_columns":{"orders":["tenant_id"]},"row_filter":{"customers":{"column":"id","op":"eq","value":1},"orders":{"column":"tenant_id","op":"eq","value":"org-a"}}}`),
		cap1("query:DELETE", `{"tables":["customers","sessions"],"row_filter":{"customers":{"column":"id","op":"eq","value":1},"sessions":{"column":"tenant_id","op":"eq","value":"org-a"}}}`),
		cap1("query:EXECUTE", `{"procedures":["sp_reconcile"]}`),
		cap1("admin:DDL", `{"operations":["create","alter"],"tables":["staging"]}`),
		cap1("admin:TRUNCATE", `{"tables":["staging_import"]}`),
	}
	ruleKey := genKey()
	ruleAIC := &ca.AICConfig{
		AgentId: "dbgw-rulesign", PrincipalUid: pu, DelegationMode: ca.DelegationAuthorized,
		DelegationAuthorization: aic.DelegationAuthorization, Capabilities: ruleCaps,
	}
	ruleCert := sign(caCert, caKey, ca.ProfileAgentProxy, "dbgw-rulesign",
		[]string{"gateway:rulesign"}, nil,
		[]string{"1.3.6.1.5.5.7.3.3"}, ruleKey, ruleAIC)

	// audit cert: a plain code-signing key, distinct from the rule signer.
	auditKey := genKey()
	auditCert := sign(caCert, caKey, ca.ProfileCodeSigning, "dbgw-audit", nil, nil, nil, auditKey, nil)

	// write everything
	writeCert(filepath.Join(out, "user.crt"), userCert.Raw)
	writeKey(filepath.Join(out, "user.key"), userKey)
	writeCert(filepath.Join(out, "agent.crt"), aicCert.Raw)
	writeKey(filepath.Join(out, "agent.key"), agentKey)
	die(os.WriteFile(filepath.Join(out, "agent.token"), []byte(jres.Token), 0o644))
	writeCert(filepath.Join(out, "tls.crt"), tlsCert.Raw)
	writeKey(filepath.Join(out, "tls.key"), tlsKey)
	writeCert(filepath.Join(out, "rulesign.crt"), ruleCert.Raw)
	writeKey(filepath.Join(out, "rulesign.key"), ruleKey)
	writeCert(filepath.Join(out, "audit.crt"), auditCert.Raw)
	writeKey(filepath.Join(out, "audit.key"), auditKey)

	fmt.Printf("kid=%s\n", jres.Header.Kid)
	fmt.Printf("agent=%s sub=%s cnf.jkt-bound\n", agentID, jres.Claims.Sub)
	fmt.Printf("wrote certs+tokens to %s\n", out)
}
