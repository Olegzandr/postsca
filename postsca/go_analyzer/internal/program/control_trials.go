package program

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
)

type TrialSymbol struct{ Module, Package, Symbol string }
type TrialSite struct {
	Package, File string
	Line          int
}
type TrialDesign struct {
	Actor        string   `json:"actor"`
	Authority    string   `json:"authority"`
	SourceDomain []string `json:"source_domain"`
	TargetDomain []string `json:"target_domain"`
	Isolated     bool     `json:"isolated"`
	Complete     bool     `json:"complete"`
}
type TrialDocument struct {
	TrialDesign
	Version    string                           `json:"version"`
	RunID      string                           `json:"run_id"`
	TargetID   string                           `json:"target_id"`
	SourceID   string                           `json:"snapshot_id"`
	BuildID    string                           `json:"build_id"`
	Source     TrialSymbol                      `json:"source"`
	FixedID    string                           `json:"fixed_controls_id"`
	Provenance struct{ Source, Locator string } `json:"provenance"`
}
type TrialRow struct {
	ID          string      `json:"trial_id"`
	RunID       string      `json:"run_id"`
	FixedID     string      `json:"fixed_controls_id"`
	Source      TrialSymbol `json:"source"`
	Target      TrialSymbol `json:"target"`
	SourceIndex *int        `json:"source_index"`
	Argument    *int        `json:"argument_index"`
	In          string      `json:"value_in"`
	Out         string      `json:"value_out"`
	Start       TrialSite   `json:"source_site"`
	End         TrialSite   `json:"target_site"`
	Design      TrialDesign `json:"design"`
}
type ControlTrials struct {
	Document                        TrialDocument
	Rows                            []TrialRow
	SHA256, RawSHA256, BinarySHA256 string
	Expected                        TraceIdentity
}

func bytesDigest(raw string) string {
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:])
}

func ParseControlTrials(document, observations, binary string) (*ControlTrials, string, error) {
	t := &ControlTrials{SHA256: bytesDigest(document), RawSHA256: bytesDigest(observations), BinarySHA256: binary}
	if err := json.Unmarshal([]byte(document), &t.Document); err != nil {
		return nil, "document", err
	}
	d := &t.Document
	if d.Version != "1" || d.RunID == "" || d.FixedID == "" || d.Source.Module == "" || d.Source.Package == "" || d.Source.Symbol == "" ||
		d.Provenance.Source != "postsca.local-control-trials/v1" {
		return nil, "document", fmt.Errorf("invalid finite trial identity")
	}
	if d.Provenance.Locator != "sha256:"+t.RawSHA256 {
		return nil, "raw", fmt.Errorf("raw observations differ from the finite trial document digest")
	}
	for _, domain := range [][]string{d.SourceDomain, d.TargetDomain} {
		seen := map[string]bool{}
		for _, hash := range domain {
			if !trialHash(hash) || seen[hash] {
				return nil, "document", fmt.Errorf("invalid or duplicate value digest in trial domain")
			}
			seen[hash] = true
		}
		if len(seen) == 0 {
			return nil, "document", fmt.Errorf("missing finite value domain")
		}
	}
	if !strings.HasPrefix(binary, "sha256:") || !trialHash(strings.TrimPrefix(binary, "sha256:")) {
		return nil, "document", fmt.Errorf("invalid instrumented binary digest")
	}
	lines := bufio.NewScanner(strings.NewReader(observations))
	lines.Buffer(make([]byte, 4096), 4<<20)
	type observationKey struct {
		trial  string
		target TrialSymbol
		index  int
	}
	seenRows := map[observationKey]bool{}
	interventions := map[string]string{}
	for lines.Scan() {
		var row TrialRow
		if err := json.Unmarshal(lines.Bytes(), &row); err != nil {
			return nil, "raw", err
		}
		if row.ID == "" || row.RunID != d.RunID || row.FixedID != d.FixedID || row.Source != d.Source || row.SourceIndex == nil || *row.SourceIndex != 0 ||
			row.Argument == nil || *row.Argument < 0 || !trialHash(row.In) || !trialHash(row.Out) || !reflect.DeepEqual(row.Design, d.TrialDesign) ||
			row.Start.Line < 1 || row.End.Line < 1 || row.Start.Package == "" || row.End.Package == "" || row.Start.File == "" || row.End.File == "" ||
			row.Target.Module == "" || row.Target.Package == "" || row.Target.Symbol == "" {
			return nil, "raw", fmt.Errorf("observation differs from the declared trial design or has incomplete value/site identity")
		}
		key := observationKey{row.ID, row.Target, *row.Argument}
		if prev, ok := interventions[row.ID]; ok && prev != row.In || seenRows[key] {
			return nil, "raw", fmt.Errorf("duplicate observation or inconsistent source intervention for trial %s", row.ID)
		}
		interventions[row.ID], seenRows[key] = row.In, true
		t.Rows = append(t.Rows, row)
	}
	if err := lines.Err(); err != nil {
		return nil, "raw", err
	}
	return t, "", nil
}

func trialHash(s string) bool {
	if len(s) != 64 || s != strings.ToLower(s) {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}
