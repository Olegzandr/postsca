package program

import (
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
)

func TestSetCountersRejectImpossibleHitsEvenWhenDigestMatches(t *testing.T) {
	for _, n := range []int{0, 1, 2} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			const block = "example.org/local/main.go:1.4"
			raw := fmt.Sprintf("mode: set\n%s,2.1 1 %d\n", block, n)
			tr := RunTrace{Document: &TraceDocument{}}
			tr.Document.Provenance.Locator = fmt.Sprintf("sha256:%x", sha256.Sum256([]byte(raw)))
			err := tr.AttachCounters(raw)
			if n > 1 {
				if err == nil || !strings.Contains(err.Error(), "0 or 1") || tr.Counters != nil {
					t.Fatalf("invalid set counter accepted: %v, %v", tr.Counters, err)
				}
				return
			}
			hits, ok := tr.Counters["go-cover:"+block]
			if err != nil || !ok || hits != uint64(n) {
				t.Fatalf("valid set counter lost: %v, %v", tr.Counters, err)
			}
		})
	}
}
