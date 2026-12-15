package handlers

import (
	"context"
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"example.org/postsca-go-analyzer/internal/program"
	"example.org/postsca-go-analyzer/internal/protocol"
)

const httpTestPrefix = `package main
import ("io"; "net/http")
func Sink(first, second []byte) {}
type Router = http.ServeMux
func forward(fn func([]byte, []byte), body []byte) { fn(body, []byte("fixed")) }
func factory(identity bool) http.Handler {
 return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
  body, err := io.ReadAll(r.Body)
  if err != nil { return }
  if identity { forward(Sink, body) } else { forward(Sink, []byte("literal")) }
 })
}
func paint(w http.ResponseWriter, r *http.Request) { body, err := io.ReadAll(r.Body); if err != nil { return }; forward(Sink, body) }
`

func httpTestSession(t *testing.T, source string) (*program.Session, protocol.ConditionRequest, string) {
	t.Helper()
	dir := t.TempDir()
	for name, data := range map[string]string{"go.mod": "module example.org/http-path-test\n\ngo 1.26\n", "main.go": source} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	ref := protocol.ProjectRef{Directory: dir, Package: ".", Tags: []string{}}
	s := program.NewSession(ref)
	s.HTTPPaths = true
	req := protocol.ConditionRequest{ProtocolVersion: protocol.Version, RequestID: "http-check", ProjectRef: ref,
		Condition: protocol.Condition{ID: "control", Kind: "data_control", Binding: protocol.Binding{ID: "target", ComponentID: "fixture", Module: "example.org/http-path-test", Package: "example.org/http-path-test", Symbol: "Sink"},
			Control: &protocol.FiniteControl{Index: 0, Extent: "choose", Actor: "actor.untrusted", SourceModel: "http_request_body"}}}
	return s, req, filepath.Join(dir, "main.go")
}

func TestServedHTTPArguments(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
		index            int
	}{
		{"returned-closure", `http.ListenAndServe(":8080", factory(true))`, "TRUE", 0},
		{"literal", `http.ListenAndServe(":8080", factory(false))`, "FALSE", 0},
		{"neighbor-argument", `http.ListenAndServe(":8080", factory(true))`, "FALSE", 1},
		{"context-is-not-function-cache", `_ = factory(false); http.ListenAndServe(":8080", factory(true))`, "TRUE", 0},
		{"reverse-function-context", `_ = factory(true); http.ListenAndServe(":8080", factory(false))`, "FALSE", 0},
		{"fresh-mux", `mux := http.NewServeMux(); mux.HandleFunc("/", paint); http.ListenAndServe(":8080", mux)`, "TRUE", 0},
		{"zero-mux-handler", `var mux http.ServeMux; mux.Handle("/", http.HandlerFunc(paint)); http.ListenAndServe(":8080", &mux)`, "TRUE", 0},
		{"typed-mux-alias", `var mux Router; mux.HandleFunc("/", paint); http.ListenAndServe(":8080", &mux)`, "TRUE", 0},
		{"default-mux", `http.HandleFunc("/", paint); http.ListenAndServe(":8080", nil)`, "TRUE", 0},
		{"explicit-default-mux", `http.HandleFunc("/", paint); http.ListenAndServe(":8080", http.DefaultServeMux)`, "TRUE", 0},
		{"server-handler", `server := &http.Server{Addr: ":8080", Handler:factory(true)}; server.ListenAndServe()`, "TRUE", 0},
		{"different-mux", `mux := http.NewServeMux(); mux.HandleFunc("/", paint); other := http.NewServeMux(); http.ListenAndServe(":8080", other)`, "UNKNOWN", 0},
		{"unserved", `var mux http.ServeMux; mux.HandleFunc("/", paint)`, "UNKNOWN", 0},
		{"two-routes", `mux := http.NewServeMux(); mux.HandleFunc("/a", paint); mux.HandleFunc("/b", paint); http.ListenAndServe(":8080", mux)`, "TRUE", 0},
		{"invalid-route", `mux := http.NewServeMux(); mux.HandleFunc("bad", paint); http.ListenAndServe(":8080", mux)`, "UNKNOWN", 0},
		{"duplicate-route", `mux := http.NewServeMux(); mux.HandleFunc("/", paint); mux.HandleFunc("/", paint); http.ListenAndServe(":8080", mux)`, "UNKNOWN", 0},
		{"invalid-listener", `http.ListenAndServe(":not-a-port", factory(true))`, "UNKNOWN", 0},
		{"nil-listener", `http.Serve(nil, factory(true))`, "UNKNOWN", 0},
		{"tls-material-unverified", `http.ListenAndServeTLS(":8080", "missing.crt", "missing.key", factory(true))`, "UNKNOWN", 0},
		{"tls-registered-route", `mux := http.NewServeMux(); mux.HandleFunc("/fixture", paint); http.ListenAndServeTLS(":8080", "", "", mux)`, "TRUE", 0},
		{"tls-other-mux", `mux := http.NewServeMux(); mux.HandleFunc("/fixture", paint); http.ListenAndServeTLS(":8080", "", "", http.NewServeMux())`, "UNKNOWN", 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, httpTestPrefix+"func main(){"+tc.body+"}\n")
			req.Condition.Control.Index = tc.index
			got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
			if got.Status != tc.want {
				t.Fatalf("want %s, got %+v", tc.want, got.Basis)
			}
			if tc.want != "UNKNOWN" {
				proof := got.Basis.HTTPPath
				if proof == nil || proof.Scope != "admitted_request" || *proof.ArgumentIndex != tc.index {
					t.Fatalf("missing exact path scope: %+v", proof)
				}
				reach := req
				reach.Condition.Kind = "operation"
				reach.Condition.State = "reachable"
				reach.Condition.Control = nil
				r := (OperationReachable{}).Check(context.Background(), s, reach)
				if r.Status != "TRUE" || r.Basis.HTTPPath == nil || r.Basis.HTTPPath.PathID != proof.PathID {
					t.Fatalf("reach/control path mismatch: %+v", r)
				}
			}
		})
	}
}

func TestRegisteredHTTPHandlerWithUnknownAddress(t *testing.T) {
	for _, tc := range []struct{ name, serve, want string }{
		{"package", `http.ListenAndServe(addr, mux)`, "TRUE"},
		{"server", `srv := &http.Server{Addr:addr, Handler:mux}; srv.ListenAndServe()`, "TRUE"},
		{"logged-server", `srv := &http.Server{Addr:addr, Handler:mux}; log.Println("start"); log.Fatal(srv.ListenAndServe())`, "TRUE"},
		{"default", `http.HandleFunc("/default", paint); http.ListenAndServe(addr, nil)`, "TRUE"},
		{"other-mux", `http.ListenAndServe(addr, http.NewServeMux())`, "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			prefix := strings.Replace(httpTestPrefix, `"io"; "net/http"`, `"io"; "net/http"; "os"; "log"`, 1)
			s, req, _ := httpTestSession(t, prefix+`func main(){_ = log.Println; addr:=os.Getenv("LISTEN_ADDR"); mux:=http.NewServeMux(); mux.HandleFunc("/fixture", paint); `+tc.serve+`}`)
			got := (HTTPArgumentControl{}).Check(t.Context(), s, req)
			if got.Status != tc.want {
				t.Fatalf("want %s, got %s: %s", tc.want, got.Status, got.Basis.Reason)
			}
			if tc.want == "TRUE" {
				seed := HTTPJointSeed(t.Context(), s, req.Condition.Binding)
				if seed == nil || got.Basis.HTTPPath == nil || seed.PathID != got.Basis.HTTPPath.PathID {
					t.Fatal("expected a replayable registered invocation")
				}
			}
		})
	}
}

func TestDecodedQueryArgument(t *testing.T) {
	const prefix = `package main
import ("net/http"; "net/http/httptest")
func Sink(a, b string){}
func pass(a string){ Sink("fixed", a) }
func paint(w http.ResponseWriter, r *http.Request){
 _ = httptest.NewRecorder
`
	for _, tc := range []struct {
		name, body, source, want string
		index                    int
	}{
		{"decoded", `pass(r.URL.Query().Get("k"))`, "http_request_input", "TRUE", 1},
		{"neighbor", `pass(r.URL.Query().Get("k"))`, "http_request_input", "FALSE", 0},
		{"legacy-body-only", `pass(r.URL.Query().Get("k"))`, "http_request_body", "UNKNOWN", 1},
		{"restricted", `v:=r.URL.Query().Get("k"); if len(v)>8{return}; pass(v)`, "http_request_input", "UNKNOWN", 1},
		{"fixed-request", `other:=httptest.NewRequest("GET","/test?k=fixed",nil); pass(other.URL.Query().Get("k"))`, "http_request_input", "FALSE", 1},
		{"unknown-key", `q:=r.URL.Query(); pass(q.Get(q.Get("k")))`, "http_request_input", "UNKNOWN", 1},
		{"separate-keys", `q:=r.URL.Query(); a:=q.Get("a"); if len(a)>8{return}; Sink(a,q.Get("b"))`, "http_request_input", "TRUE", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.body+`};func main(){mux:=http.NewServeMux(); mux.HandleFunc("/test",paint);http.ListenAndServeTLS(":443","","",mux)}`)
			req.Condition.Control.Index = tc.index
			req.Condition.Control.SourceModel = tc.source
			s.ClassShapes = true // Enable the same-path length guards used by analyze.
			result := (HTTPArgumentControl{}).Check(t.Context(), s, req)
			if result.Status != tc.want {
				t.Fatalf("want %s, got %s: %s", tc.want, result.Status, result.Basis.Reason)
			}
			if tc.want == "TRUE" {
				seed := HTTPJointSeed(t.Context(), s, req.Condition.Binding)
				if seed == nil || result.Basis.HTTPPath.PathID != seed.PathID || !seed.Route.OwnsQuerySource(seed.Arguments[tc.index].SourceID) {
					t.Fatal("missing same-request query proof for the selected argument")
				}
			}
		})
	}
}

func TestLocalHandlerEvidenceDoesNotEstablishAdmission(t *testing.T) {
	s, req, _ := httpTestSession(t, `package main
import ("io"; "net/http")
func Sink([]byte, string) {}
func paint(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	key := r.URL.Query().Get("key")
	Sink(body, key)
}
func main() {}`)
	_, all, err := s.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	target := resolveOperationSymbol(all[req.Condition.Binding.Package], req.Condition.Binding).fn
	ev := handlerArgumentSites(s, all, target)
	if len(ev) != 4 || !strings.Contains(ev[0].Detail, "request body") ||
		!strings.Contains(ev[2].Detail, "query parameter") {
		t.Fatalf("expected both local argument provenances, got %v", ev)
	}
	req.Condition.Kind, req.Condition.State = "operation", "reachable"
	got := (OperationReachable{}).Check(context.Background(), s, req)
	if got.Status == "TRUE" {
		t.Fatal("unregistered callback was treated as reachable")
	}
}

func TestHTTPUnknownEffectsAndByteDomains(t *testing.T) {
	for _, tc := range []struct{ name, statement, extra, want, extent string }{
		{"string-roundtrip", `forward(Sink, []byte(string(body)))`, "", "TRUE", "choose"},
		{"suffix-choose", `forward(Sink, []byte(string(body)+"!"))`, "", "UNKNOWN", "choose"},
		{"suffix-influence", `forward(Sink, []byte(string(body)+"!"))`, "", "TRUE", "influence"},
		{"address-write", `body[0] = 1; forward(Sink, body)`, "", "UNKNOWN", "choose"},
		{"unknown-call", `body = opaque(body); forward(Sink, body)`, `func opaque(b []byte) []byte { panic("opaque") }`, "UNKNOWN", "choose"},
		{"limit-reader", `body, err := io.ReadAll(io.LimitReader(r.Body, 3)); if err != nil { return }; forward(Sink, body)`, "", "UNKNOWN", "choose"},
		{"unknown-guard", `if len(body) > 3 { return }; forward(Sink, body)`, "", "UNKNOWN", "choose"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := `body, err := io.ReadAll(r.Body); if err != nil { return }; `
			if tc.name == "limit-reader" {
				read = ""
			}
			source := httpTestPrefix + tc.extra + `func main(){ http.ListenAndServe(":8080", http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){` + read + tc.statement + `})) }`
			s, req, _ := httpTestSession(t, source)
			req.Condition.Control.Extent = tc.extent
			got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
			if got.Status != tc.want {
				t.Fatalf("want %s got %+v", tc.want, got)
			}
		})
	}
}

func TestHTTPSourceSnapshotAndPhysicalCoordinates(t *testing.T) {
	source := httpTestPrefix + "//line invented.go:999\nfunc main(){ http.ListenAndServe(\":8080\", factory(false)) }\n"
	s, req, file := httpTestSession(t, source)
	if _, _, err := s.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	changed := strings.Replace(source, "factory(false)", "factory(true)", 1)
	if err := os.WriteFile(file, []byte(changed), 0600); err != nil {
		t.Fatal(err)
	}
	old := (HTTPArgumentControl{}).Check(context.Background(), s, req)
	if old.Status != "FALSE" {
		t.Fatalf("parsed snapshot changed: %+v", old)
	}
	digest := fmt.Sprintf("%x", sha256.Sum256([]byte(source)))
	for _, point := range old.Basis.Evidence {
		if point.File != file || point.SHA256 != digest || point.Line >= 999 {
			t.Fatalf("evidence does not refer to stored physical bytes: %+v", point)
		}
	}
	fresh := program.NewSession(req.ProjectRef)
	fresh.HTTPPaths = true
	now := (HTTPArgumentControl{}).Check(context.Background(), fresh, req)
	if now.Status != "TRUE" || old.Basis.HTTPPath.PathID == now.Basis.HTTPPath.PathID {
		t.Fatalf("new parse did not distinguish changed input: %+v", now)
	}
}

func TestHTTPGlobalInitializationIsNotAssumedAway(t *testing.T) {
	for _, extra := range []string{`func init(){ http.HandleFunc("/",paint) }`, `var registered = register(); func register()bool{http.HandleFunc("/",paint); return true}`} {
		s, req, _ := httpTestSession(t, httpTestPrefix+extra+`func main(){http.ListenAndServe(":8080",nil)}`)
		got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
		if got.Status != "UNKNOWN" {
			t.Fatalf("initializer ignored: %+v", got)
		}
	}
}

func TestHTTPPathAfterPassiveInit(t *testing.T) {
	const initData = `type Label struct{ Text string }
var labels []Label
var ready = true
var copied = ready
func init() { ready = false }
func init() {
	var a Label
	a.Text = "example"
	labels = append(labels, a)
	ready = true
}
`
	for _, tc := range []struct{ name, prefix, want string }{
		{"separate-data", "", "TRUE"},
		{"depends-on-ordered-writes", "if !ready {return};", "TRUE"},
		{"depends-on-opaque-global-copy", "if !copied {return};", "UNKNOWN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httpTestPrefix + initData + "func main(){" + tc.prefix + `http.ListenAndServe(":8080",http.HandlerFunc(paint))}`
			s, req, _ := httpTestSession(t, source)
			got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
			if got.Status != tc.want {
				t.Fatalf("want %s, got %s: %s", tc.want, got.Status, got.Basis.Reason)
			}
			req.Condition.Kind, req.Condition.State, req.Condition.Control = "operation", "reachable", nil
			reach := (OperationReachable{}).Check(context.Background(), s, req)
			if reach.Status != tc.want || tc.want == "TRUE" && (reach.Basis.HTTPPath == nil ||
				reach.Basis.HTTPPath.PathID != got.Basis.HTTPPath.PathID) {
				t.Fatalf("reachability differs on the same HTTP path: %+v", reach)
			}
		})
	}
}

func TestNestedTestRequestDoesNotReplaceOuterClientScope(t *testing.T) {
	prefix := strings.Replace(httpTestPrefix, `"net/http")`, `"net/http"; "net/http/httptest")`, 1)
	source := prefix + `func main(){http.ListenAndServe(":8080",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 inner:=http.HandlerFunc(func(http.ResponseWriter,*http.Request){})
 inner.ServeHTTP(httptest.NewRecorder(),httptest.NewRequest("GET","/",nil))
 body,err:=io.ReadAll(r.Body);if err!=nil{return};forward(Sink,body)
}))}`
	s, req, _ := httpTestSession(t, source)
	got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
	if got.Status != "TRUE" || got.Basis.HTTPPath == nil || got.Basis.HTTPPath.Scope != "admitted_request" {
		t.Fatalf("outer scope was replaced: %+v", got)
	}
}

func TestConcreteServeHTTPRespectsTheRequestRoute(t *testing.T) {
	prefix := strings.Replace(httpTestPrefix, `"net/http")`, `"net/http"; "net/http/httptest"; "strings")`, 1)
	for _, tc := range []struct{ pattern, path, want string }{{"/known", "/known", "FALSE"}, {"/known", "/other", "UNKNOWN"}, {"/known/", "/known/../other", "UNKNOWN"}, {"/known/", "/known//other", "UNKNOWN"}, {"/known/", "/known/%2e%2e/other", "UNKNOWN"}} {
		source := prefix + fmt.Sprintf(`func main(){mux:=http.NewServeMux();mux.HandleFunc(%q,paint);mux.ServeHTTP(httptest.NewRecorder(),httptest.NewRequest("POST",%q,strings.NewReader("fixed-body")))}`, tc.pattern, tc.path)
		s, req, _ := httpTestSession(t, source)
		got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
		if got.Status != tc.want {
			t.Fatalf("route %s: want %s got %+v", tc.path, tc.want, got)
		}
		if got.Basis.HTTPPath != nil && got.Basis.HTTPPath.Scope != "test_request" {
			t.Fatalf("a constructed test request became external control: %+v", got.Basis.HTTPPath)
		}
	}
}

func TestHTTPVariadicCollectionIsNotAnArbitraryByteString(t *testing.T) {
	source := `package main
import("io";"net/http")
func Sink(values []string) {}
func wrap(values ...string) { Sink(values) }
func main(){http.ListenAndServe(":8080",http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
 body,err:=io.ReadAll(r.Body);if err!=nil{return};wrap(string(body))
}))}`
	s, req, _ := httpTestSession(t, source)
	got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
	if got.Status != "UNKNOWN" {
		t.Fatalf("One controlled collection element was generalized to arbitrary collection control: %+v", got)
	}
}

func TestImportedInitializerCannotBeAssumedToLeaveDefaultMuxEmpty(t *testing.T) {
	_, req, file := httpTestSession(t, httpTestPrefix+`func main(){http.HandleFunc("/",paint);http.ListenAndServe(":8080",nil)}`)
	dir := filepath.Dir(file)
	dep := filepath.Join(dir, "dep")
	if err := os.Mkdir(dep, 0700); err != nil {
		t.Fatal(err)
	}
	for path, source := range map[string]string{
		filepath.Join(dep, "go.mod"): "module example.org/registered\n\ngo 1.26\n",
		filepath.Join(dir, "go.mod"): "module example.org/http-path-test\n\ngo 1.26\n\nrequire example.org/registered v0.0.0\nreplace example.org/registered => ./dep\n",
		file:                         strings.Replace(httpTestPrefix, `"net/http")`, `"net/http"; _ "example.org/registered")`, 1) + `func main(){http.HandleFunc("/",paint);http.ListenAndServe(":8080",nil)}`,
	} {
		if err := os.WriteFile(path, []byte(source), 0600); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ name, decl, want string }{
		{"registers", `func init(){http.HandleFunc("/",func(http.ResponseWriter,*http.Request){})}`, "UNKNOWN"},
		{"method-only", `type marker int;func (marker) init(){http.HandleFunc("/",func(http.ResponseWriter,*http.Request){})}`, "TRUE"},
		{"empty", `func init(){}`, "TRUE"},
		{"writes-passive-data", `var initialized bool;func init(){initialized=true}`, "TRUE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			src := "package registered\nimport \"net/http\"\nvar _ http.Handler\n" + tc.decl
			if err := os.WriteFile(filepath.Join(dep, "init.go"), []byte(src), 0600); err != nil {
				t.Fatal(err)
			}
			s := program.NewSession(req.ProjectRef)
			s.HTTPPaths = true
			got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
			if got.Status != tc.want || got.Status == "UNKNOWN" && !strings.Contains(got.Basis.Reason, "initialization") {
				t.Fatalf("want %s: %+v", tc.want, got)
			}
		})
	}
}

func TestStandardPackageInitOnlyTaintsDefaultMux(t *testing.T) {
	prefix := strings.Replace(httpTestPrefix, `"net/http")`, `"net/http"; _ "expvar")`, 1)
	for _, tc := range []struct{ name, body, want string }{
		{"default", `http.HandleFunc("/",paint);http.ListenAndServe(":8080",nil)`, "UNKNOWN"},
		{"private", `m:=http.NewServeMux();m.HandleFunc("/",paint);http.ListenAndServe(":8080",m)`, "TRUE"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+"func main(){"+tc.body+"}")
			got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
			if got.Status != tc.want || got.Status == "UNKNOWN" && !strings.Contains(got.Basis.Reason, "initialization") {
				t.Fatalf("want %s: %+v", tc.want, got)
			}
		})
	}
}
