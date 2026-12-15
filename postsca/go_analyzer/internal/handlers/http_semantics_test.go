package handlers

// These cases compare the model to an ordinary native httptest request. The
// oracle executes neither a listener nor a vulnerability payload.
import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
)

const httpOraclePrefix = `package main
import("io";"net/http";"strings")
var calls int
var seen []byte
func Sink(b []byte)bool{calls++;seen=b;return true}
func badLHS()[]bool{panic("before RHS")}
func freshBody(b []byte)io.Reader{return strings.NewReader(string(b))}
type NilHandler struct{}
func(*NilHandler)ServeHTTP(http.ResponseWriter,*http.Request){}
func paint(w http.ResponseWriter,r *http.Request){body,err:=io.ReadAll(r.Body);if err!=nil{return};_ = Sink(body)}
`

func checkHTTPNativeOracle(t *testing.T, source, want string, wantCalls int, wantBytes string) {
	t.Helper()
	s, req, file := httpTestSession(t, source+"\n"+`func main(){http.ListenAndServe(":8080",newHandler())}`)
	native := fmt.Sprintf(`package main
import("net/http/httptest";"strings";"testing")
func TestOrdinaryRequestOracle(t *testing.T){
 calls=0;seen=nil
 func(){defer func(){_ = recover()}();newHandler().ServeHTTP(httptest.NewRecorder(),httptest.NewRequest("POST","/",strings.NewReader("payload")))}()
 if calls!=%d || string(seen)!=%q{t.Fatalf("calls=%%d bytes=%%x",calls,seen)}
}`, wantCalls, wantBytes)
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "oracle_test.go"), []byte(native), 0600); err != nil {
		t.Fatal(err)
	}
	command := exec.Command(filepath.Join(runtime.GOROOT(), "bin", "go"), "test", "-count=1", "-run", "TestOrdinaryRequestOracle")
	command.Dir = filepath.Dir(file)
	if raw, err := command.CombinedOutput(); err != nil {
		t.Fatalf("native oracle: %v\n%s", err, raw)
	}
	got := (HTTPArgumentControl{}).Check(context.Background(), s, req)
	if got.Status != want {
		t.Fatalf("native calls=%d bytes=%q; want model %s got %s / %s", wantCalls, wantBytes, want, got.Status, got.Basis.Reason)
	}
}

func TestHTTPGoEvaluationOrderMatchesNativeRequests(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"false-and", `flag:=false; _ = flag && Sink(body)`},
		{"true-or", `flag:=true; _ = flag || Sink(body)`},
		{"lhs-before-rhs", `badLHS()[0] = Sink(body)`},
		{"typed-nil-interface", `var concrete *NilHandler=nil;var handler http.Handler=concrete;if handler==nil{_ = Sink(body)}`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httpOraclePrefix + `func newHandler()http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){body,err:=io.ReadAll(r.Body);if err!=nil{return};` + tc.body + `})}`
			checkHTTPNativeOracle(t, source, "UNKNOWN", 0, "")
		})
	}
}

func TestHTTPReaderStateMatchesNativeRequests(t *testing.T) {
	for _, tc := range []struct{ name, body, want, text string }{
		{"first-read", `_ = Sink(body)`, "TRUE", "payload"},
		{"second-read", `body,_ = io.ReadAll(r.Body);_ = Sink(body)`, "FALSE", ""},
		{"aliased-reader", `alias:=r.Body;body,_ = io.ReadAll(alias);_ = Sink(body)`, "FALSE", ""},
		{"fresh-reader", `body,_ = io.ReadAll(freshBody(body));_ = Sink(body)`, "TRUE", "payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httpOraclePrefix + `func newHandler()http.Handler{return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){body,err:=io.ReadAll(r.Body);if err!=nil{return};` + tc.body + `})}`
			checkHTTPNativeOracle(t, source, tc.want, 1, tc.text)
		})
	}
}

func TestHTTPMuxStorageMatchesNativeRequests(t *testing.T) {
	for _, tc := range []struct {
		name, factory, want, text string
		calls                     int
	}{
		{"copy-zero-mux", `var original http.ServeMux;copied:=original;copied.HandleFunc("/",paint);return &original`, "UNKNOWN", "", 0},
		{"copy-nested-mux", `original:=holder{Mux:http.ServeMux{}};copied:=original;copied.Mux.HandleFunc("/",paint);return &original.Mux`, "UNKNOWN", "", 0},
		{"value-receiver-copy", `original:=holder{Mux:http.ServeMux{}};original.registerValue();return &original.Mux`, "UNKNOWN", "", 0},
		{"pointer-receiver", `original:=holder{Mux:http.ServeMux{}};original.registerPointer();return &original.Mux`, "TRUE", "payload", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httpOraclePrefix + `type holder struct{Mux http.ServeMux}
func(h holder)registerValue(){h.Mux.HandleFunc("/",paint)}
func(h *holder)registerPointer(){h.Mux.HandleFunc("/",paint)}
func newHandler()http.Handler{` + tc.factory + `}`
			checkHTTPNativeOracle(t, source, tc.want, tc.calls, tc.text)
		})
	}
}
