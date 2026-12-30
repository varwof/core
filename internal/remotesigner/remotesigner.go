// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

// Package remotesigner provides a crypto.Signer that delegates signing
// to a remote hsm-proxy instance over HTTP.
package remotesigner

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	pki "github.com/varwof/types"
)

// RemoteSigner implements crypto.Signer by delegating to a hsm-proxy endpoint.
type RemoteSigner struct {
	endpoint string // e.g. "https://127.0.0.1:8445"
	keyAlias string // key alias on the HSM
	pub      crypto.PublicKey
	client   *http.Client
}

// Config configures a RemoteSigner.
type Config struct {
	Endpoint  string // HSM proxy URL (e.g. "https://127.0.0.1:8445")
	KeyAlias  string // key alias on the HSM
	TLSCert   string // client TLS cert for mTLS
	TLSKey    string // client TLS key for mTLS
	CACert    string // CA cert to verify remote signer TLS certificate (Tier 3)
	AuthToken string // Bearer token for API auth
}

// New creates a RemoteSigner and fetches the public key from the HSM proxy.
func New(cfg Config) (*RemoteSigner, error) {
	if cfg.Endpoint == "" {
		return nil, fmt.Errorf("endpoint is required")
	}
	if cfg.KeyAlias == "" {
		return nil, fmt.Errorf("key_alias is required")
	}
	// H13 fix: reject non-HTTPS endpoints — Bearer token and signing digest
	// would be transmitted in cleartext, enabling MITM attacks.
	if !strings.HasPrefix(cfg.Endpoint, "https://") {
		return nil, fmt.Errorf("endpoint must use https:// (got %q) — plaintext signing requests are not allowed", cfg.Endpoint)
	}

	// Build HTTP client (with optional mTLS)
	transport := &http.Transport{}
	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.TLSCert != "" && cfg.TLSKey != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLSCert, cfg.TLSKey)
		if err != nil {
			return nil, fmt.Errorf("load TLS cert: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if cfg.CACert != "" {
		caPEM, err := os.ReadFile(cfg.CACert)
		if err != nil {
			return nil, fmt.Errorf("read CA cert: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caPEM) {
			return nil, fmt.Errorf("no valid PEM in CA cert file")
		}
		tlsCfg.RootCAs = pool
	}
	transport.TLSClientConfig = tlsCfg

	rs := &RemoteSigner{
		endpoint: cfg.Endpoint,
		keyAlias: cfg.KeyAlias,
		client: &http.Client{
			Transport: transport,
			Timeout:   30 * time.Second,
		},
	}

	// Set auth header helper
	rs.client.Transport = &authTransport{
		inner:     transport,
		authToken: cfg.AuthToken,
	}

	// Fetch public key from HSM proxy
	if err := rs.fetchPublicKey(); err != nil {
		return nil, fmt.Errorf("fetch public key: %w", err)
	}

	return rs, nil
}

// authTransport adds Bearer token to requests.
type authTransport struct {
	inner     http.RoundTripper
	authToken string
}

func (t *authTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if t.authToken != "" {
		req.Header.Set("Authorization", "Bearer "+t.authToken)
	}
	return t.inner.RoundTrip(req)
}

// fetchPublicKey retrieves the public key from the HSM proxy.
func (s *RemoteSigner) fetchPublicKey() error {
	resp, err := s.client.Get(s.endpoint + "/v1/pubkey?alias=" + url.QueryEscape(s.keyAlias))
	if err != nil {
		return fmt.Errorf("GET pubkey: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		body, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("GET pubkey: HTTP %d: %s", resp.StatusCode, string(body))
	}

	var result struct {
		PublicKey string `json:"public_key"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	pemData, err := base64.StdEncoding.DecodeString(result.PublicKey)
	if err != nil {
		return fmt.Errorf("decode pubkey base64: %w", err)
	}

	block, _ := pem.Decode(pemData)
	if block == nil {
		return fmt.Errorf("no PEM block in pubkey response")
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		// ML-DSA / Composite ML-DSA public keys are not known to crypto/x509.
		if p, e := pki.ParseMLDSAPublicKeySPKI(block.Bytes); e == nil {
			pub = p
		} else if cp, e2 := pki.ParseCompositeMLDSAPublicKeySPKI(block.Bytes); e2 == nil {
			pub = cp
		} else {
			return fmt.Errorf("parse pubkey: %w", err)
		}
	}
	s.pub = pub
	return nil
}

// Public returns the public key.
func (s *RemoteSigner) Public() crypto.PublicKey {
	return s.pub
}

type signRequest struct {
	KeyAlias      string `json:"key_alias"`
	Algorithm     string `json:"algorithm,omitempty"`
	HashAlg       string `json:"hash_alg,omitempty"`
	Hash          string `json:"hash,omitempty"`
	Message       string `json:"message,omitempty"`
	Padding       string `json:"padding,omitempty"`
	PSSSaltLength *int   `json:"pss_salt_length,omitempty"`
}

// Sign delegates signing to the HSM proxy.
//
// Digest-based algorithms (ECDSA/RSA PKCS#1 v1.5/RSA-PSS) send the digest in
// "hash" plus algorithm metadata. Raw-message algorithms (Ed25519, ML-DSA,
// Composite ML-DSA) send the full message in "message" and the algorithm name
// in "algorithm". Existing proxies that only understand key_alias/hash remain
// compatible with the classical digest path.
func (s *RemoteSigner) Sign(_ io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	req := signRequest{KeyAlias: s.keyAlias}
	var rawAlgOID asn1.ObjectIdentifier
	var raw bool
	var pssOpts *rsa.PSSOptions

	switch s.pub.(type) {
	case ed25519.PublicKey:
		raw = true
		req.Algorithm = "ed25519"
	case *pki.CompositePublicKey:
		cp := s.pub.(*pki.CompositePublicKey)
		oid, ok := pki.CompositeMLDSAOIDFromName(cp.Alg)
		if !ok {
			return nil, fmt.Errorf("remote signer: unknown composite algorithm %q", cp.Alg)
		}
		raw = true
		rawAlgOID = oid
		req.Algorithm = cp.Alg
	default:
		if name, _, err := pki.MLDSAPublicKeyInfo(s.pub); err == nil {
			oid, ok := pki.MLDSAOIDFromName(name)
			if !ok {
				return nil, fmt.Errorf("remote signer: unknown ML-DSA algorithm %q", name)
			}
			raw = true
			rawAlgOID = oid
			req.Algorithm = name
		}
	}

	if raw {
		req.Message = base64.StdEncoding.EncodeToString(msg)
	} else {
		_, isRSA := s.pub.(*rsa.PublicKey)
		if isRSA {
			req.Algorithm = "rsa"
		} else {
			req.Algorithm = "ecdsa"
		}
		if opts != nil {
			if p, ok := opts.(*rsa.PSSOptions); ok {
				pssOpts = p
				req.Algorithm = "rsa-pss"
				req.Padding = "pss"
				sl := int(p.SaltLength)
				req.PSSSaltLength = &sl
			}
			if h := opts.HashFunc(); h != 0 {
				req.HashAlg = hashAlgName(h)
			}
		}
		req.Hash = base64.StdEncoding.EncodeToString(msg)
	}

	body, err := json.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("marshal request: %w", err)
	}
	resp, err := s.client.Post(s.endpoint+"/v1/sign", "application/json", bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("POST sign: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != 200 {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("POST sign: HTTP %d: %s", resp.StatusCode, string(respBody))
	}

	var result struct {
		Signature string `json:"signature"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode response: %w", err)
	}
	sig, err := base64.StdEncoding.DecodeString(result.Signature)
	if err != nil {
		return nil, fmt.Errorf("decode signature base64: %w", err)
	}

	// Verify signatures whose format we can safely check against the
	// advertised public key (raw-message and PSS paths).
	if raw {
		switch pub := s.pub.(type) {
		case ed25519.PublicKey:
			if !ed25519.Verify(pub, msg, sig) {
				return nil, fmt.Errorf("remote signer: Ed25519 signature verification failed")
			}
		default:
			handled, verr := pki.VerifyPQCSignature(
				pki.AlgorithmIdentifier{Algorithm: rawAlgOID}, msg, sig, s.pub)
			if !handled || verr != nil {
				return nil, fmt.Errorf("remote signer: PQC signature verification failed: %w", verr)
			}
		}
	} else if pssOpts != nil {
		pub, ok := s.pub.(*rsa.PublicKey)
		if !ok {
			return nil, fmt.Errorf("remote signer: PSS options for non-RSA key %T", s.pub)
		}
		h := pssOpts.Hash
		if h == 0 && opts != nil {
			h = opts.HashFunc()
		}
		if h == 0 {
			return nil, fmt.Errorf("remote signer: PSS requires a hash algorithm")
		}
		if verr := rsa.VerifyPSS(pub, h, msg, sig, &rsa.PSSOptions{
			SaltLength: pssOpts.SaltLength, Hash: h,
		}); verr != nil {
			return nil, fmt.Errorf("remote signer: RSA-PSS signature verification failed: %w", verr)
		}
	}
	return sig, nil
}

func hashAlgName(h crypto.Hash) string {
	switch h {
	case crypto.SHA256:
		return "sha256"
	case crypto.SHA384:
		return "sha384"
	case crypto.SHA512:
		return "sha512"
	case crypto.SHA1:
		return "sha1"
	default:
		return ""
	}
}
