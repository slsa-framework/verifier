// SPDX-FileCopyrightText: Copyright 2026 The SLSA Authors
// SPDX-License-Identifier: Apache-2.0

package slsa

import (
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/policylabs/attestation"

	"github.com/slsa-framework/verifier/pkg/slsa/controls"
	"github.com/slsa-framework/verifier/pkg/slsa/eval"
)

// paramsReadOutsideControls lists the parameters the verifier itself
// reads, apart from the ones controls declare: expected_source binds the
// builder to the source repository.
var paramsReadOutsideControls = []string{"expected_source"}

// unusedParamsNotice names the parameters the caller set that none of
// the controls which ran declares, so a typo or a parameter meant for a
// control that does not apply to this attestation does not pass for a
// check. Empty when every parameter was consumed. It never fails the
// verification: a statement it cannot read yields no notice.
func unusedParamsNotice(vopts *VerificationOptions, stmt attestation.Statement, ran ...[]*controls.Control) string {
	if len(vopts.Params) == 0 {
		return ""
	}
	predicate, err := extractPredicate(stmt)
	if err != nil {
		return ""
	}
	predicateType := string(stmt.GetPredicateType())
	buildType := eval.BuildTypeOf(predicate)

	used := make(map[string]bool, len(paramsReadOutsideControls))
	for _, p := range paramsReadOutsideControls {
		used[p] = true
	}
	if vopts.ForceTrack == controls.TrackSource {
		// Source attestation selection prefers tag provenance for it.
		used["expected_tag"] = true
	}
	for _, list := range ran {
		for _, c := range list {
			ck := applicableCheck(c, predicateType, buildType)
			if ck == nil {
				continue
			}
			for _, p := range slices.Concat(ck.Parameters, ck.OptionalParameters) {
				used[p] = true
			}
		}
	}

	var unused []string
	for name := range vopts.Params {
		if !used[name] {
			unused = append(unused, name)
		}
	}
	if len(unused) == 0 {
		return ""
	}
	sort.Strings(unused)
	return fmt.Sprintf("parameters not used by any control that ran: %s", strings.Join(unused, ", "))
}
