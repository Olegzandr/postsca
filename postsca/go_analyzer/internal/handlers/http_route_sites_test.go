package handlers

import (
	"context"
	"go/types"
	"strings"
	"testing"
)

func TestHTTPRouteSitesKeepExecutionUnverified(t *testing.T) {
	const source = `package main
import ("net/http"; "os")
func Sink() {}
func Unregistered() {}
func Nested() {}
func helper() { if os.Getenv("ENABLED") == "yes" { Sink() }; _ = func(){ Nested() } }
func endpoint(w http.ResponseWriter, r *http.Request){ helper() }
func other(w http.ResponseWriter, r *http.Request){ Unregistered() }
func main(){ if os.Getenv("ENABLE_ROUTE") == "yes" { http.HandleFunc("/", endpoint) } }`
	s, req, _ := httpTestSession(t, source)
	s.CallCoverage = true
	roots, all, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"Unregistered", "Nested"} {
		fn := roots[0].Types.Scope().Lookup(name).(*types.Func)
		if points := httpRouteSites(context.Background(), s, all, fn, req); len(points) != 0 {
			t.Fatalf("unexpected callback chain for %s: %+v", name, points)
		}
	}
	req.Condition.Kind, req.Condition.State, req.Condition.Control = "operation", "reachable", nil
	result := (OperationReachable{}).Check(context.Background(), s, req)
	var names []string
	for _, ev := range result.Basis.Evidence {
		if strings.HasSuffix(ev.Detail, "Execution of this path is unverified.") {
			names = append(names, ev.Function)
		}
	}
	if result.Status != "UNKNOWN" || result.Basis.HTTPPath != nil || len(names) != 3 ||
		!strings.HasSuffix(names[0], ".main") || !strings.HasSuffix(names[1], ".endpoint") || !strings.HasSuffix(names[2], ".helper") {
		t.Fatalf("status=%s, callback chain=%v, basis=%+v", result.Status, names, result.Basis)
	}
}

func TestCallbackEntryIndependentOfStartup(t *testing.T) {
	const source = `package main
import ("net/http"; "os")
func Sink(keep bool){}
func direct(w http.ResponseWriter,r *http.Request){Sink(false)}
func guarded(w http.ResponseWriter,r *http.Request){if r.Context().Value("state")!=nil{Sink(true)}}
func skipped(w http.ResponseWriter,r *http.Request){if false{Sink(true)}}
func absent(w http.ResponseWriter,r *http.Request){Sink(true)}
func main(){
 if os.Getenv("START")==""{return}
 http.HandleFunc("/one",direct); http.HandleFunc("/two",guarded)
 http.HandleFunc("/three",guarded); http.HandleFunc("/four",skipped)
}`
	s, req, _ := httpTestSession(t, source)
	s.CallCoverage = true
	req.Condition.Kind, req.Condition.State, req.Condition.Control = "operation", "reachable", nil
	r := (OperationReachable{}).Check(context.Background(), s, req)
	if r.Status != "UNKNOWN" || r.Basis.HTTPPath != nil {
		t.Fatalf("conditional evidence escaped its scope: %+v", r)
	}
	seen := map[string]string{}
	for _, ev := range r.Basis.Evidence {
		if !strings.HasPrefix(ev.Detail, "Handler-entry check:") {
			continue
		}
		if _, duplicate := seen[ev.Function]; duplicate {
			t.Fatalf("duplicate callback: %s", ev.Function)
		}
		seen[ev.Function] = ev.Detail
	}
	const pkg = "example.org/http-path-test."
	if len(seen) != 3 || !strings.Contains(seen[pkg+"direct"], "argument constraints require separate evidence") ||
		!strings.Contains(seen[pkg+"guarded"], "UNKNOWN") || !strings.Contains(seen[pkg+"skipped"], "returned before the target") {
		t.Fatalf("unexpected callback-local observations: %v", seen)
	}
}
