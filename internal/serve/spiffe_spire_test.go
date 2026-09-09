// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/varwof/core/internal/ca"
	pki "github.com/varwof/types"
)

// TestSPIFFEBuildMatchesSPIEReference validates that our SPIFFE ID
// construction (types.BuildSPIFFEID) is byte-for-byte identical to SPIRE's own
// canonical construction (spiffeid.FromSegments) and passes SPIRE's strict
// parser (spiffeid.FromString).
func TestSPIFFEBuildMatchesSPIEReference(t *testing.T) {
	cases := []struct {
		td   string
		path string
	}{
		{"varwof.com", "alice"},
		{"example.org", "agent-1"},
		{"corp.example.net", "workload/scheduler-a"},
	}

	for _, c := range cases {
		ours := pki.BuildSPIFFEID(c.td, c.path)

		// Byte-for-byte equivalence with SPIRE's canonical construction:
		// FromSegments joins the trust domain + path segments exactly as we do.
		spireTD := spiffeid.RequireTrustDomainFromString(c.td)
		spireSegs, err := spiffeid.FromSegments(spireTD, append([]string{"agent"}, splitPath(c.path)...)...)
		if err != nil {
			t.Fatalf("SPIRE FromSegments(%q, %q): %v", c.td, c.path, err)
		}
		if spireSegs.String() != ours {
			t.Fatalf("SPIRE canonical %q != ours %q", spireSegs.String(), ours)
		}

		// SPIRE round-trip must be byte-identical, trust domain and path
		// segments must match.
		parsed, err := spiffeid.FromString(ours)
		if err != nil {
			t.Fatalf("SPIRE rejects our ID %q: %v", ours, err)
		}
		if parsed.String() != ours {
			t.Fatalf("SPIRE did not round-trip our ID: %q != %q", parsed.String(), ours)
		}
		if parsed != spireSegs {
			t.Fatalf("SPIRE parsed ID %q != canonical %q", parsed.String(), spireSegs.String())
		}
		if parsed.TrustDomain().Name() != c.td {
			t.Fatalf("SPIRE parsed trust domain %q, want %q", parsed.TrustDomain().Name(), c.td)
		}
		// Path segments must be individually valid per SPIFFE spec.
		for _, seg := range strings.Split(strings.Trim(parsed.Path(), "/"), "/") {
			if err := spiffeid.ValidatePathSegment(seg); err != nil {
				t.Fatalf("SPIRE rejects path segment %q in %q: %v", seg, ours, err)
			}
		}
	}
}

// TestSPIFFEIssuedCertSANMatchesSPIEReference drives the real C3 SPIFFE
// issuance path and confirms the SPIFFE ID embedded in the issued certificate
// SAN URI is accepted by SPIRE's parser and carries the expected trust domain.
func TestSPIFFEIssuedCertSANMatchesSPIEReference(t *testing.T) {
	srv, _, caCert, caKey := newTestServerWithCASpiffe(t, "varwof.com")
	ts := httptest.NewServer(srv)
	defer ts.Close()

	body := spiffeC3Body(t, caCert, caKey, map[string]any{
		"is_spiffe":           true,
		"spiffe_trust_domain": "varwof.com",
	})

	resp := authedPost(t, ts, "/api/v1/certs", "application/json", strings.NewReader(string(body)))
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		bb := make([]byte, 4096)
		n, _ := resp.Body.Read(bb)
		t.Fatalf("expected 200, got %d: %s", resp.StatusCode, string(bb[:n]))
	}

	var result struct {
		CertPEM  string `json:"cert_pem"`
		SPIFFEID string `json:"spiffe_id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		t.Fatal(err)
	}

	// The response carries the SPIFFE ID we embedded.
	parsed, err := spiffeid.FromString(result.SPIFFEID)
	if err != nil {
		t.Fatalf("SPIRE rejects issued SPIFFE ID %q: %v", result.SPIFFEID, err)
	}
	if parsed.TrustDomain().Name() != "varwof.com" {
		t.Fatalf("SPIRE trust domain %q, want varwof.com", parsed.TrustDomain().Name())
	}

	// The SAN URI in the parsed certificate must carry the same canonical ID.
	block, _ := pem.Decode([]byte(result.CertPEM))
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	sanSPIFFE := spiffeSANFromCert(t, cert)
	sanParsed, err := spiffeid.FromString(sanSPIFFE)
	if err != nil {
		t.Fatalf("SPIRE rejects SAN SPIFFE ID %q: %v", sanSPIFFE, err)
	}
	if sanParsed != parsed {
		t.Fatalf("SAN SPIFFE %q != response SPIFFE %q", sanSPIFFE, result.SPIFFEID)
	}

	// The AIC identity is the plain agent name; the SPIFFE identity is purely
	// a SAN concern (semantics established by the P0-2 unification).
	aic, err := ca.ParseAIC(cert)
	if err != nil {
		t.Fatal(err)
	}
	if aic == nil {
		t.Fatal("expected AIC extension")
	}
	if aic.AgentId != "spiffe-ag-1" {
		t.Fatalf("AIC AgentId: expected plain spiffe-ag-1, got %s", aic.AgentId)
	}
}

func spiffeSANFromCert(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" {
			return u.String()
		}
	}
	t.Fatal("no SPIFFE URI in certificate SAN")
	return ""
}

// splitPath breaks a slash path into its segments ("workload/scheduler-a" →
// ["workload", "scheduler-a"]) so they can be fed to SPIRE's FromSegments.
func splitPath(p string) []string {
	segs := strings.Split(p, "/")
	out := segs[:0]
	for _, s := range segs {
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}

// TestSPIFFETrustDomainCharsetParityWithSPIRE asserts that our
// validSPIFFETrustDomain agrees with SPIRE's trust-domain acceptance for a
// representative charset matrix (RFC 7555 §2.1), documenting that we mirror
// the reference implementation rather than just "at least one dot".
func TestSPIFFETrustDomainCharsetParityWithSPIRE(t *testing.T) {
	tds := []string{
		"varwof.com",
		"example.org",
		"a-b_c.d",
		"nodots",
		"UPPER.COM", // uppercase is invalid per RFC 7555 (we lowercase first)
		"bad~.com",  // invalid char
		"a b.com",   // space
		"a:b.com",   // colon
		"a/b.com",   // slash
		"",          // empty
		"@x.com",    // invalid char
		"123.456",   // numeric labels
		"_lead.com", // underscore allowed by SPIFFE trust-domain charset
		"x",         // no dot
	}

	for _, td := range tds {
		lower := strings.ToLower(td)
		ours := validSPIFFETrustDomain(lower)
		// SPIRE acceptance of the (lowercased) trust domain. Note we compare
		// against the lowercased domain because trust domains are
		// case-insensitive and we normalize first.
		_, spireErr := spiffeid.FromString("spiffe://" + lower + "/agent/x")
		spireOK := spireErr == nil

		// Security property: our acceptance must be a SUBSET of SPIRE's — we
		// never accept a trust domain SPIRE rejects on charset grounds. We are
		// allowed to be stricter (at-least-one-dot policy, no '/' inside the
		// trust domain), so ours may be false where SPIRE is true.
		if ours && !spireOK {
			t.Errorf("trust domain %q: we accept %v but SPIRE rejects (subset violated)", td, ours)
		}
	}

	// Document our deliberate stricter-than-SPIRE policy decisions: SPIRE
	// itself accepts a dotted-less trust domain and lets '/' fall through as a
	// path separator, but we require dotted names and a clean trust domain.
	for _, td := range []string{"nodots", "x", "a/b.com"} {
		lower := strings.ToLower(td)
		if validSPIFFETrustDomain(lower) {
			t.Errorf("expected %q to be rejected by our stricter policy", td)
		}
		if _, err := spiffeid.FromString("spiffe://" + lower + "/agent/x"); err != nil {
			t.Errorf("SPIRE unexpectedly rejects %q: %v (SPIRE is looser here)", td, err)
		}
	}
}
