// Package observe records only this test driver's predefined trials.
package observe

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path"
	"runtime"
	"strconv"
	"strings"
)

const module = "example.org/ci-trials"

type Symbol struct {
	Module  string `json:"module"`
	Package string `json:"package"`
	Symbol  string `json:"symbol"`
}
type Site struct {
	Package string `json:"package"`
	File    string `json:"file"`
	Line    int    `json:"line"`
}
type Design struct {
	Actor     string   `json:"actor"`
	Authority string   `json:"authority"`
	Source    []string `json:"source_domain"`
	Target    []string `json:"target_domain"`
	Complete  bool     `json:"complete"`
	Isolated  bool     `json:"isolated"`
}
type Observation struct {
	TrialID       string `json:"trial_id"`
	RunID         string `json:"run_id"`
	FixedControls string `json:"fixed_controls_id"`
	Design        Design `json:"design"`
	Source        Symbol `json:"source"`
	SourceIndex   int    `json:"source_index"`
	SourceSite    Site   `json:"source_site"`
	Target        Symbol `json:"target"`
	Argument      int    `json:"argument_index"`
	TargetSite    Site   `json:"target_site"`
	Input         string `json:"value_in"`
	Output        string `json:"value_out"`
}

var row Observation
var trialNumber int

func digest(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func Start(runID, variant string, domain []string) {
	keys := make([]string, len(domain))
	for i, value := range domain {
		keys[i] = digest(value)
	}
	row = Observation{RunID: runID, FixedControls: "ci:" + variant,
		Design: Design{Actor: "actor.untrusted", Authority: "writable", Source: keys, Target: keys,
			Complete: variant != "partial", Isolated: variant != "confounded"}}
	if variant == "rights-unknown" {
		row.Design.Authority = "unknown"
	}
}

// Caller gets the actual post-inlining call frame of the instrumented API.
func Caller() Site {
	_, file, line, ok := runtime.Caller(2)
	if !ok {
		panic("missing call site")
	}
	name := strings.ReplaceAll(file, "\\", "/")
	return Site{Package: path.Dir(name), File: path.Base(name), Line: line}
}

func Source(site Site, value string) {
	row.Source = Symbol{module, module + "/input", "Read"}
	row.SourceSite, row.Input = site, digest(value)
}

func Target(pkg, name string, index int, site Site, value string) {
	trialNumber++
	row.TrialID = "observation-" + strconv.Itoa(trialNumber)
	row.Target = Symbol{module, module + "/" + pkg, name}
	row.Argument, row.TargetSite, row.Output = index, site, digest(value)
	if err := json.NewEncoder(os.Stdout).Encode(row); err != nil {
		panic(err)
	}
}
