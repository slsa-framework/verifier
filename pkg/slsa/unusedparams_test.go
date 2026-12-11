// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package slsa

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/slsa-framework/verifier/pkg/slsa/controls"
)

func TestUnusedParamsNotice(t *testing.T) {
	t.Parallel()
	const predicateType = "https://slsa.dev/provenance/v1"
	stmt := loadTestStatement(t, "v1-build.intoto.json") // buildType https://example.com/buildType@v1
	ctrl := func(buildType string, params, optional []string) *controls.Control {
		return &controls.Control{ID: "c", Checks: []controls.Check{{
			PredicateType: predicateType, BuildTypes: []string{buildType},
			Expression: "true", Parameters: params, OptionalParameters: optional,
		}}}
	}
	applies := ctrl("https://example.com/buildType@v1", []string{"expected_branch"}, []string{"expected_tag"})
	elsewhere := ctrl("https://elsewhere.example.com/buildType", []string{"expected_tag"}, nil)

	// A parameter an applicable control declares is used, required or optional.
	opts := &VerificationOptions{Params: map[string]any{"expected_branch": "main", "expected_tag": "v1"}}
	assert.Empty(t, unusedParamsNotice(opts, stmt, []*controls.Control{applies}))

	// expected_tag only declared by a control for another buildType: the
	// case of slsa-framework/verifier#50.
	opts = &VerificationOptions{Params: map[string]any{"expected_tag": "nonexistent-tag"}}
	assert.Equal(t, "parameters not used by any control that ran: expected_tag",
		unusedParamsNotice(opts, stmt, []*controls.Control{elsewhere}))

	// Several, sorted; a typo is reported too.
	opts = &VerificationOptions{Params: map[string]any{"expected_tg": "v1", "expected_branch": "main", "zzz": 1}}
	assert.Equal(t, "parameters not used by any control that ran: expected_tg, zzz",
		unusedParamsNotice(opts, stmt, []*controls.Control{applies}))

	// expected_source is read by the verifier itself.
	opts = &VerificationOptions{Params: map[string]any{"expected_source": "github.com/o/r"}}
	assert.Empty(t, unusedParamsNotice(opts, stmt))

	// No parameters, no notice.
	assert.Empty(t, unusedParamsNotice(&VerificationOptions{}, stmt, []*controls.Control{applies}))
}
