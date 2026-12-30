// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package main

import (
	"crypto"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/varwof/core/internal"
	"github.com/varwof/core/internal/ca"
	"github.com/varwof/core/internal/pqcms"
	"github.com/varwof/engine/db"
	"github.com/varwof/pkcs7"
)

const auditAnchorSchema = "varwof.audit.anchor.v1"

type auditAnchor struct {
	Schema        string `json:"schema"`
	GeneratedAt   string `json:"generated_at"`
	Entries       int    `json:"entries"`
	HeadID        int    `json:"head_id"`
	HeadTimestamp string `json:"head_timestamp"`
	HeadHash      string `json:"head_hash"`
	Verified      bool   `json:"verified"`
}

func cmdAuditAnchor(cfg *internal.Config, database *db.DB, args []string) error {
	fs := flag.NewFlagSet("audit anchor", flag.ExitOnError)
	outPath := fs.String("out", "", bundle.T(curLang, "cli.flag_out"))
	certPath := fs.String("cert", "", bundle.T(curLang, "cli.flag_signer_cert"))
	keyPath := fs.String("key", "", bundle.T(curLang, "cli.flag_signer_key"))
	chainPath := fs.String("chain", "", bundle.T(curLang, "cli.flag_chain"))
	password := fs.String("password", "", "private key decryption password (default: PKI_KEY_PASSWORD env)")
	fs.Parse(args)

	if *outPath == "" {
		return ef("cli.err_out_required")
	}
	if (*keyPath == "") != (*certPath == "") {
		return ef("cli.err_cert_key_required")
	}

	var (
		signCert *x509.Certificate
		signKey  crypto.Signer
		chain    []*x509.Certificate
		hash     crypto.Hash
	)
	if *keyPath != "" {
		pwd := *password
		if pwd == "" {
			pwd = os.Getenv("PKI_KEY_PASSWORD")
		}
		var err error
		signCert, signKey, err = ca.LoadSigner(*certPath, *keyPath, pwd)
		if err != nil {
			return fmt.Errorf("load signer: %w", err)
		}
		if *chainPath != "" {
			chain, err = loadChain(*chainPath)
			if err != nil {
				return fmt.Errorf("load chain: %w", err)
			}
		}
		if cfg.Defaults.Hash != "" {
			hash = parseHash(cfg.Defaults.Hash)
		}
	}

	snap, err := database.VerifyAuditChainSnapshot()
	if err != nil {
		return err
	}

	anchor := auditAnchor{
		Schema:        auditAnchorSchema,
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		Entries:       snap.Count,
		HeadID:        snap.ID,
		HeadTimestamp: snap.Timestamp,
		HeadHash:      snap.Hash,
		Verified:      true,
	}
	data, err := json.MarshalIndent(anchor, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal anchor: %w", err)
	}
	data = append(data, '\n')

	var sigDER []byte
	if signKey != nil {
		sigDER, err = pqcms.BuildSignedDataWithHash(pkcs7.OIDData, data, signCert, signKey, chain, hash)
		if err != nil {
			return fmt.Errorf("sign anchor: %w", err)
		}
	}

	if err := os.WriteFile(*outPath, data, 0644); err != nil {
		return fmt.Errorf("write anchor: %w", err)
	}
	if sigDER != nil {
		sigPath := *outPath + ".p7s"
		if err := os.WriteFile(sigPath, sigDER, 0644); err != nil {
			return fmt.Errorf("write anchor signature: %w", err)
		}
		pfln("cli.audit_anchor_signed", sigPath)
	}
	pfln("cli.audit_anchor_written", *outPath, snap.Count, snap.ID, snap.Hash)
	return nil
}

func cmdAuditAnchorVerify(args []string) error {
	fs := flag.NewFlagSet("audit anchor-verify", flag.ExitOnError)
	filePath := fs.String("file", "", bundle.T(curLang, "cli.flag_anchor_file"))
	sigPath := fs.String("sig", "", bundle.T(curLang, "cli.flag_sig_file"))
	certPath := fs.String("cert", "", bundle.T(curLang, "cli.flag_signer_cert"))
	fs.Parse(args)
	if *filePath == "" {
		*filePath = fs.Arg(0)
	}
	if *filePath == "" {
		return ef("cli.err_file_required")
	}
	if *sigPath == "" {
		*sigPath = *filePath + ".p7s"
	}

	data, err := os.ReadFile(*filePath)
	if err != nil {
		return fmt.Errorf("read anchor: %w", err)
	}
	var anchor auditAnchor
	if err := json.Unmarshal(data, &anchor); err != nil {
		return fmt.Errorf("parse anchor: %w", err)
	}
	if err := validateAuditAnchor(&anchor); err != nil {
		return err
	}

	sigDER, err := os.ReadFile(*sigPath)
	if err != nil {
		return fmt.Errorf("read anchor signature: %w", err)
	}
	signerCert, err := pqcms.VerifyDetached(sigDER, data)
	if err != nil {
		return fmt.Errorf("verify anchor signature: %w", err)
	}
	if *certPath != "" {
		expected, err := loadCertificateFile(*certPath)
		if err != nil {
			return err
		}
		if !expected.Equal(signerCert) {
			return fmt.Errorf("anchor signer %q does not match pinned certificate %s", signerCert.Subject.String(), *certPath)
		}
	}

	pfln("cli.audit_anchor_verified", anchor.Entries, anchor.HeadID, anchor.HeadHash, signerCert.Subject.String())
	return nil
}

func validateAuditAnchor(a *auditAnchor) error {
	if a.Schema != auditAnchorSchema {
		return ef("cli.audit_anchor_bad_schema", a.Schema)
	}
	if _, err := time.Parse(time.RFC3339, a.GeneratedAt); err != nil {
		return ef("cli.audit_anchor_bad_time", a.GeneratedAt)
	}
	if !a.Verified {
		return ef("cli.audit_anchor_not_verified")
	}
	if a.Entries < 0 {
		return ef("cli.audit_anchor_bad_entries", a.Entries)
	}
	if a.Entries == 0 {
		if a.HeadID != 0 || a.HeadHash != "" || a.HeadTimestamp != "" {
			return ef("cli.audit_anchor_head_mismatch")
		}
		return nil
	}
	if a.HeadID <= 0 || a.HeadTimestamp == "" {
		return ef("cli.audit_anchor_head_mismatch")
	}
	if len(a.HeadHash) != 64 {
		return ef("cli.audit_anchor_head_mismatch")
	}
	if _, err := hex.DecodeString(a.HeadHash); err != nil {
		return ef("cli.audit_anchor_head_mismatch")
	}
	return nil
}

func loadCertificateFile(path string) (*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read certificate: %w", err)
	}
	block, _ := pem.Decode(data)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, fmt.Errorf("no certificate block found in %s", path)
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("parse certificate: %w", err)
	}
	return cert, nil
}
