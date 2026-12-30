// SPDX-FileCopyrightText: 2026 Jijie Wei (varwof)
// SPDX-License-Identifier: AGPL-3.0

package serve

import (
	"crypto/x509"
	"encoding/json"

	"github.com/varwof/core/internal/ca"
	"github.com/varwof/engine/db"
)

// persistAICExtension records structured AIC metadata (including the PQC
// deployment metadata) for a newly issued AIC-bearing certificate. It is
// best-effort: failure to write the auxiliary index must not fail issuance.
func (s *Server) persistAICExtension(caName, serial string, cert *x509.Certificate, policy string) {
	if s == nil || cert == nil {
		return
	}
	aic, err := ca.ParseAIC(cert)
	if err != nil || aic == nil {
		return
	}
	database := s.getDB()
	if database == nil {
		return
	}
	capsJSON, _ := json.Marshal(aic.Capabilities)
	daJSON, _ := json.Marshal(aic.DelegationAuthorization)
	aicJSON, _ := json.Marshal(aic)
	pqcMeta, _ := aic.AICMetadataJSON(policy)
	ext := &db.AICExtension{
		CAName:           caName,
		SerialNumber:     serial,
		AgentID:          aic.AgentId,
		PrincipalUID:     aic.PrincipalUid.String(),
		CapabilitiesJSON: string(capsJSON),
		AICJSON:          string(aicJSON),
		PQCMetadataJSON:  pqcMeta,
	}
	if len(daJSON) > 0 {
		daStr := string(daJSON)
		ext.DelegationAuthJSON = &daStr
	}
	if existing, gerr := s.getAICExtensionByCert(caName, serial); gerr == nil && existing != nil {
		_ = database.UpdateAICExtension(ext)
		return
	}
	if e := s.getEngine(); e != nil {
		_ = e.UpsertAICExtension(ext)
		return
	}
	_ = database.InsertAICExtension(ext)
}
