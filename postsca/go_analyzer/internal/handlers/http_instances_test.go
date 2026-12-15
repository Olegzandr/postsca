package handlers

import (
	"context"
	"example.org/postsca-go-analyzer/internal/protocol"
	"reflect"
	"strings"
	"testing"
)

func TestHTTPInstancesContinueActualBodiesAndSelectContext(t *testing.T) {
	for _, method := range []bool{false, true} {
		t.Run(map[bool]string{false: "function", true: "method"}[method], func(t *testing.T) {
			prefix := `package main
import("net/http";"io")
type Pad struct{}
func Sink(a,b []byte) []byte{return a}
func(*Pad) Sink(a,b []byte) []byte{return a}
func bridge(f func([]byte,[]byte)[]byte,b []byte)[]byte{return f(b,[]byte("[]"))}
`
			target := "Sink"
			setup := ""
			if method {
				target = "p.Sink"
				setup = "p:=&Pad{};"
			}
			source := prefix + `func main(){` + setup + `http.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){b,_:=io.ReadAll(r.Body);first:=bridge(` + target + `,[]byte("ordinary"));_=first;bridge(` + target + `,b)});http.ListenAndServe(":8080",nil)}`
			session, req, _ := httpTestSession(t, source)
			if method {
				req.Condition.Binding.Symbol = "(*Pad).Sink"
			}
			session.ClassShapes = true
			search := EnumerateHTTPInstances(context.Background(), session, req.Condition.Binding, 4096, 128)
			if len(search.Instances) != 2 || !search.SearchComplete || !search.StatesComplete {
				t.Fatalf("%+v", search)
			}
			if search.Instances[0].Call != search.Instances[1].Call {
				t.Fatal("not one physical wrapper point")
			}
			if reflect.DeepEqual(search.Instances[0].Seed.Frames, search.Instances[1].Seed.Frames) {
				t.Fatal("actual parameter contexts merged")
			}
			for i, want := range []string{"FALSE", "TRUE"} {
				selection := search.Instances[i].Selection
				session.HTTPInstance = &selection
				result := (HTTPArgumentControl{}).Check(context.Background(), session, req)
				if result.Status != want {
					t.Fatalf("instance%d: %+v", i, result)
				}
				seed := HTTPJointSeed(context.Background(), session, req.Condition.Binding)
				if !reflect.DeepEqual(seed, search.Instances[i].Seed) {
					t.Fatal("selected replay differs from enumeration")
				}
			}
			if session.LoadCount() != 1 {
				t.Fatal("project reloaded")
			}
		})
	}
}

func TestHTTPInstancesCompletenessAndRoutes(t *testing.T) {
	prefix := `package main
import("net/http";"io";"os")
var _ = os.Getenv
func Sink(a,b []byte){}
func paint(w http.ResponseWriter,r *http.Request){b,_:=io.ReadAll(r.Body);Sink(b,nil)}
func hidden(){Sink(nil,nil)}
`
	// Avoid a nonconstant global in real input: the import is kept used by a dead body.
	prefix = strings.Replace(prefix, "var _ = os.Getenv", "func environment(){_ = os.Getenv(\"X\")}", 1)
	cases := []struct {
		name, body string
		count      int
		complete   bool
		limit      int
	}{
		{"unserved", `http.HandleFunc("/",paint)`, 0, true, 128},
		{"no-calls", `_ = 1`, 0, true, 128},
		{"two-routes", `http.HandleFunc("/a",paint);http.HandleFunc("/b",paint);http.ListenAndServe(":8080",nil)`, 2, true, 128},
		{"configured-address", `http.HandleFunc("/a",paint);http.ListenAndServe(os.Getenv("ADDR"),nil);hidden()`, 1, false, 128},
		{"unknown-continuation", `Sink(nil,nil);if os.Getenv("X")=="x"{Sink(nil,nil)}`, 1, false, 128},
		{"limit", `Sink(nil,nil);Sink(nil,nil)`, 1, false, 1},
		{"loop", `Sink(nil,nil);for{}`, 1, false, 128},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s, r, _ := httpTestSession(t, prefix+"func main(){"+tc.body+"}")
			out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, tc.limit)
			if len(out.Instances) != tc.count || out.SearchComplete != tc.complete || out.StatesComplete != tc.complete {
				t.Fatalf("%+v", out)
			}
			if tc.complete != (len(out.Reasons) == 0) {
				t.Fatal("completeness not justified")
			}
		})
	}
}

func TestHTTPInstancesUnsupportedTargetRetainsFirstOnly(t *testing.T) {
	source := `package main
import "strings"
func Sink(a,b []byte)[]byte{return []byte(strings.ToUpper(string(a)))}
func main(){Sink([]byte("x"),nil);Sink([]byte("y"),nil)}
`
	s, r, _ := httpTestSession(t, source)
	out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, 128)
	if len(out.Instances) != 1 || out.SearchComplete || out.StatesComplete || len(out.Reasons) == 0 {
		t.Fatalf("%+v", out)
	}
	selection := out.Instances[0].Selection
	s.HTTPInstance = &selection
	r.Condition = protocol.Condition{ID: "reachable", Kind: "operation", State: "reachable", Binding: r.Condition.Binding}
	if got := (OperationReachable{}).Check(context.Background(), s, r); got.Status != "TRUE" {
		t.Fatalf("earlier fact lost: %+v", got)
	}
}

func TestHTTPInstancesCallSearchAndValueStatesAreSeparate(t *testing.T) {
	source := `package main
import "os"
func Sink(a,b string){}
func main(){Sink(os.Getenv("VALUE"),"ordinary")}`
	s, r, _ := httpTestSession(t, source)
	out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, 128)
	if len(out.Instances) != 1 || !out.SearchComplete || out.StatesComplete || len(out.Reasons) != 1 || out.Reasons[0].Code != "unknown_argument_domain" {
		t.Fatalf("%+v", out)
	}
}

func TestHTTPInstancesReturnedValuesAndUnsupportedWrites(t *testing.T) {
	t.Run("returned-value", func(t *testing.T) {
		source := `package main
import("net/http";"io")
func Sink(a,b []byte)[]byte{return b}
func main(){http.HandleFunc("/",func(w http.ResponseWriter,r *http.Request){body,_:=io.ReadAll(r.Body);returned:=Sink([]byte("fixed"),body);Sink(returned,[]byte("independent"))});http.ListenAndServe(":8080",nil)}`
		s, r, _ := httpTestSession(t, source)
		out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, 128)
		if len(out.Instances) != 2 || !out.SearchComplete || !out.StatesComplete {
			t.Fatalf("%+v", out)
		}
		for i, want := range []string{"FALSE", "TRUE"} {
			selection := out.Instances[i].Selection
			s.HTTPInstance = &selection
			got := (HTTPArgumentControl{}).Check(context.Background(), s, r)
			if got.Status != want {
				t.Fatalf("return discarded, call%d: %+v", i, got)
			}
		}
	})
	t.Run("field-write-is-not-skipped", func(t *testing.T) {
		source := `package main
type Pad struct{Enabled bool}
func(p *Pad) Sink(a,b string){p.Enabled=false}
func main(){p:=&Pad{Enabled:true};p.Sink("first","x");if p.Enabled{p.Sink("not-reached","x")}}`
		s, r, _ := httpTestSession(t, source)
		r.Condition.Binding.Symbol = "(*Pad).Sink"
		out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, 128)
		if len(out.Instances) != 1 || !out.SearchComplete || !out.StatesComplete || len(out.Reasons) != 0 {
			t.Fatalf("the receiver write must rule out the second call: %+v", out)
		}
	})
	t.Run("unsupported-multiple-assignment", func(t *testing.T) {
		source := `package main
type Pad struct{Enabled bool}
func(p *Pad) Sink(a,b string){p.Enabled,b=false,"x"}
func main(){p:=&Pad{Enabled:true};p.Sink("first","x");if p.Enabled{p.Sink("not-reached","x")}}`
		s, r, _ := httpTestSession(t, source)
		r.Condition.Binding.Symbol = "(*Pad).Sink"
		out := EnumerateHTTPInstances(context.Background(), s, r.Condition.Binding, 4096, 128)
		if len(out.Instances) != 1 || out.SearchComplete || out.StatesComplete || len(out.Reasons) == 0 || !strings.Contains(out.Reasons[0].Reason, "assignment target") {
			t.Fatalf("target effect was silently discarded: %+v", out)
		}
	})
}
