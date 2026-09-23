// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto/x509"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/ca"
)

// jwksCacheEntry is a cached JWK Set body plus the cache key it was built for.
type jwksCacheEntry struct {
	key  string
	data []byte
}

// jwksCacheKey derives a cache key from the configured CA set and the on-disk
// state (size + mtime) of each CA's cert and key files. Any change to a CA's
// certificate or key file invalidates the cache, so JWKS stays fresh without
// re-reading PEM files on every request.
func jwksCacheKey(cfg *internal.Config) string {
	names := make([]string, 0, len(cfg.CAs))
	for name := range cfg.CAs {
		names = append(names, name)
	}
	sort.Strings(names)

	var b strings.Builder
	for _, name := range names {
		caCfg := cfg.CAs[name]
		if caCfg.Cert == "" {
			continue
		}
		b.WriteString(name)
		b.WriteString("=")
		b.WriteString(fileState(caCfg.Cert))
		b.WriteString(",")
		b.WriteString(fileState(caCfg.Key))
		b.WriteString(";")
	}
	return b.String()
}

func fileState(path string) string {
	if path == "" {
		return "?"
	}
	st, err := os.Stat(path)
	if err != nil {
		return "?"
	}
	return fmt.Sprintf("%d:%d", st.Size(), st.ModTime().UnixNano())
}

// serveJWKS handles GET /.well-known/jwks.json. It exposes the public keys of
// every configured CA as a JWK Key Set (RFC 7517), binding each key's kid to
// the certificate's SPKI hash so X.509 chain verification and AIC-JWT JWS
// verification anchor to the same trust root.
func (s *Server) serveJWKS(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		s.apiErr(w, r, http.StatusMethodNotAllowed, "api.method_not_allowed", "")
		return
	}

	cfg := s.getConfig()
	key := jwksCacheKey(cfg)

	s.jwksMu.Lock()
	if s.jwksEntry == nil || s.jwksEntry.key != key {
		certs := make([]*x509.Certificate, 0, len(cfg.CAs))
		for name, caCfg := range cfg.CAs {
			if caCfg.Cert == "" {
				continue
			}
			cert, _, err := ca.LoadSigner(caCfg.Cert, caCfg.Key, s.resolvePassword(name, caCfg.Password))
			if err != nil {
				slog.Warn("jwks: skip CA (load failed)", "ca", name, "error", err)
				continue
			}
			certs = append(certs, cert)
		}

		data, err := ca.BuildJWKSJSON(certs)
		if err != nil {
			s.jwksMu.Unlock()
			slog.Error("jwks: build failed", "error", err)
			s.apiErr(w, r, http.StatusInternalServerError, "api.internal_error", "")
			return
		}
		s.jwksEntry = &jwksCacheEntry{key: key, data: data}
	}
	data := s.jwksEntry.data
	s.jwksMu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Write(data)
}
