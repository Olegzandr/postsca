package handlers

import (
	"context"
	"testing"
)

// A named function implements Handler through its ServeHTTP method, not by
// virtue of having the same function signature as net/http.HandlerFunc.
func TestHTTPNamedHandlerDynamicType(t *testing.T) {
	for _, tc := range []struct {
		name, factory, extra, want string
		calls                      int
	}{
		{"custom-conversion", `return Drop(paint)`, "", "UNKNOWN", 0},
		{"custom-assignment", `var h Drop=paint; return h`, "", "UNKNOWN", 0},
		{"custom-interface", `var h http.Handler=Drop(paint); return h`, "", "UNKNOWN", 0},
		{"custom-return", `return declared()`, `func declared()Drop{return paint}`, "UNKNOWN", 0},
		{"custom-mux-handle", `mux:=http.NewServeMux();mux.Handle("/",Drop(paint));return mux`, "", "UNKNOWN", 0},
		{"standard-conversion", `return http.HandlerFunc(paint)`, "", "TRUE", 1},
		{"standard-assignment", `var h http.HandlerFunc=paint;return h`, "", "TRUE", 1},
		{"standard-alias", `return Callback(paint)`, `type Callback=http.HandlerFunc`, "TRUE", 1},
		{"standard-return", `return declared()`, `func declared()http.HandlerFunc{return paint}`, "TRUE", 1},
		{"handlefunc-wraps-custom-function", `mux:=http.NewServeMux();mux.HandleFunc("/",Drop(paint));return mux`, "", "TRUE", 1},
		{"ordinary-function-parameter", `return wrap(paint)`, `func wrap(fn func(http.ResponseWriter,*http.Request))http.Handler{return http.HandlerFunc(fn)}`, "TRUE", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			source := httpOraclePrefix + `type Drop func(http.ResponseWriter,*http.Request)
func(Drop)ServeHTTP(http.ResponseWriter,*http.Request){}
` + tc.extra + `
func newHandler()http.Handler{` + tc.factory + `}`
			bytes := ""
			if tc.calls != 0 {
				bytes = "payload"
			}
			checkHTTPNativeOracle(t, source, tc.want, tc.calls, bytes)
			s, req, _ := httpTestSession(t, source+"\n"+`func main(){http.ListenAndServe(":8080",newHandler())}`)
			req.Condition.Kind = "operation"
			req.Condition.State = "reachable"
			req.Condition.Control = nil
			reachable := (OperationReachable{}).Check(context.Background(), s, req)
			if reachable.Status != tc.want {
				t.Fatalf("native calls=%d; expected reachable=%s, got %+v", tc.calls, tc.want, reachable)
			}
			t.Logf("native calls=%d; reachable=%s; control=%s", tc.calls, reachable.Status, tc.want)
		})
	}
}
