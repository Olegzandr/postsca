package handlers

import "testing"

func TestRecordedEvidenceRequiresNegotiation(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		counts := map[string]int{}
		for _, c := range RegistryForSession(enabled).Capabilities() {
			counts[c.Kind]++
		}
		wantSequence, wantProtection := 0, 0
		if enabled {
			wantSequence, wantProtection = 3, 4
		}
		if counts["sequence"] != wantSequence || counts["protection"] != wantProtection {
			t.Fatalf("extension=%v: sequence=%d protection=%d", enabled, counts["sequence"], counts["protection"])
		}
	}
}
