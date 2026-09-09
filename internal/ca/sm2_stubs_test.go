// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

//go:build !gmsm

package ca

import "testing"

// TestSM2Stubs verifies that SM2-related functions return clear errors
// when compiled without -tags gmsm. Moved to a separate file with a build
// guard so it is excluded from gmsm builds where sm2Supported is true.
func TestSM2Stubs(t *testing.T) {
	if sm2Supported {
		t.Fatal("sm2Supported should be false without gmsm tag")
	}
	if isSM2Key(nil) {
		t.Fatal("isSM2Key should be false")
	}
	if _, err := generateSM2Key(); err == nil {
		t.Fatal("expected SM2 unsupported error")
	}
	if _, err := marshalSM2PrivateKey(nil); err == nil {
		t.Fatal("expected SM2 marshal error")
	}
	if _, err := createSM2Certificate(nil, nil, nil, nil); err == nil {
		t.Fatal("expected SM2 create error")
	}
	if _, err := parseSM2Certificate(nil); err == nil {
		t.Fatal("expected SM2 parse error")
	}
	if _, err := parseSM2PrivateKeyPEM(nil, nil); err == nil {
		t.Fatal("expected SM2 key parse error")
	}
	if exportSM2Key(nil) != nil {
		t.Fatal("exportSM2Key should pass through")
	}
}

func TestGenerateSubCAKey_SM2Unsupported(t *testing.T) {
	if _, err := GenerateSubCAKey("sm2"); err == nil {
		t.Fatal("expected SM2 unsupported error")
	}
}
