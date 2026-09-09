// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

//go:build gmsm

// core 侧对金标向量的验证 —— 与 gateway 仓库 gmsm_golden_test.go 读取同一组
// 字节（testdata/gmsm/，两仓库内逐字节一致）：core 自检其签发路径的可观结果，
// 并与 gateway 侧验证结论保持一致（同一 DER、双侧均验证通过）。
//
// 向量由 core 生产签发路径（ca.Sign + BuildAIC + 纯 SM2-with-SM3）签出，
// 签出需核心能力的再生成步骤见 core 文档（工具不入库）。

package ca

import (
	"encoding/asn1"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	gmx509 "github.com/tjfoc/gmsm/x509"
)

// goldenCoreExpected 对应该测试数据目录中的 expected.json。
type goldenCoreExpected struct {
	LeafCN          string `json:"leafCN"`
	IssuerCN        string `json:"issuerCN"`
	SignatureAlgOID string `json:"signatureAlgOID"`
	AgentID         string `json:"agentId"`
	PrincipalRealm  string `json:"principalRealm"`
	PrincipalID     string `json:"principalId"`
}

func loadGoldenCore(t *testing.T) (goldenCoreExpected, []byte, []byte, []byte) {
	t.Helper()
	dir := filepath.Join("testdata", "gmsm")
	read := func(name string) []byte {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("read testdata/gmsm/%s: %v", name, err)
		}
		return b
	}
	var exp goldenCoreExpected
	if err := json.Unmarshal(read("expected.json"), &exp); err != nil {
		t.Fatalf("parse expected.json: %v", err)
	}
	return exp, read("root.der"), read("intermediate.der"), read("leaf.der")
}

// TestSM2GoldenVectorRoundTrip 对 core 自己签出的金标链做一致性验证：
//  1. 全链必须为纯 SM2-with-SM3（OID 1.2.156.10197.1.501）；
//  2. 链上验签（gmsm CheckSignatureFrom）逐级通过；
//  3. AIC 扩展可被 core 的 ParseAIC 还原，内容与签发配置一致。
//
// 与 gateway 侧演练同一组字节（gateway 版本见 gateway 仓库 gmsm_golden_test.go）。
func TestSM2GoldenVectorRoundTrip(t *testing.T) {
	exp, rootDER, interDER, leafDER := loadGoldenCore(t)

	leafCert, err := parseSM2Certificate(leafDER)
	if err != nil {
		t.Fatalf("parse leaf: %v", err)
	}

	// 1) 全链纯 SM2-with-SM3。
	for name, der := range map[string][]byte{"root": rootDER, "intermediate": interDER, "leaf": leafDER} {
		gc, err := gmx509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("gmsm parse %s: %v", name, err)
		}
		if gc.SignatureAlgorithm != gmx509.SM2WithSM3 {
			t.Fatalf("%s signature algorithm %v, want SM2WithSM3", name, gc.SignatureAlgorithm)
		}
	}

	// 2) 链上验签逐级通过。
	gcLeaf, err := gmx509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}
	gcInter, err := gmx509.ParseCertificate(interDER)
	if err != nil {
		t.Fatal(err)
	}
	gcRoot, err := gmx509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	if err := gcLeaf.CheckSignatureFrom(gcInter); err != nil {
		t.Fatalf("leaf <- intermediate verify: %v", err)
	}
	if err := gcInter.CheckSignatureFrom(gcRoot); err != nil {
		t.Fatalf("intermediate <- root verify: %v", err)
	}

	// 发行字段。
	if leafCert.Subject.CommonName != exp.LeafCN {
		t.Fatalf("leaf CN %q != %q", leafCert.Subject.CommonName, exp.LeafCN)
	}
	if leafCert.Issuer.CommonName != exp.IssuerCN {
		t.Fatalf("leaf issuer %q != %q", leafCert.Issuer.CommonName, exp.IssuerCN)
	}

	// 3) AIC 还原（core 侧 ParseAIC）。
	aic, err := ParseAIC(leafCert)
	if err != nil {
		t.Fatalf("ParseAIC: %v", err)
	}
	if aic == nil {
		t.Fatal("expected non-nil AIC")
	}
	if aic.AgentId != exp.AgentID {
		t.Fatalf("AIC agentId %q != %q", aic.AgentId, exp.AgentID)
	}
	if aic.PrincipalUid.Realm != exp.PrincipalRealm || aic.PrincipalUid.Identifier != exp.PrincipalID {
		t.Fatalf("AIC principalUid mismatch: %+v", aic.PrincipalUid)
	}
	if !aic.DelegationAuthorization.isPresent() {
		t.Fatal("AIC delegationAuthorization must be present")
	}
	if !aic.DelegationAuthorization.SignatureAlgorithm.Algorithm.Equal(
		asn1.ObjectIdentifier{1, 2, 156, 10197, 1, 501}) {
		t.Fatalf("DA signature algorithm %v, want 1.2.156.10197.1.501",
			aic.DelegationAuthorization.SignatureAlgorithm.Algorithm)
	}
	if exp.SignatureAlgOID != "1.2.156.10197.1.501" {
		t.Fatalf("expected.json signatureAlgOID drifted: %q", exp.SignatureAlgOID)
	}
}
