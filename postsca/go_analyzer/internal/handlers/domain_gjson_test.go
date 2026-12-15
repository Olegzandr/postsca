package handlers

import (
	"testing"

	"example.org/postsca-go-analyzer/internal/protocol"
)

func TestGJSONDocumentAtHTTPCall(t *testing.T) {
	const prefix = `package main
import ("net/http"; "io")
type reader = io.Reader
func Sink(document, key string){}
func handle(w http.ResponseWriter, r *http.Request){
`
	const suffix = `};func main(){m:=http.NewServeMux(); m.HandleFunc("/test",handle); http.ListenAndServeTLS(":443","","",m)}`
	for _, tc := range []struct {
		name, body, origin string
		consumed           bool
	}{
		{"body", `b,err:=io.ReadAll(r.Body); if err!=nil{return}; Sink(string(b),"key")`, "externally_chosen_unrestricted", true},
		{"whole-query-field", `Sink(r.URL.Query().Get("document"),"key")`, "externally_chosen_unrestricted", true},
		{"query-is-only-key", `Sink("{}",r.URL.Query().Get("key"))`, "application_fixed", true},
		{"transformed", `Sink(r.URL.Query().Get("part")+"suffix","key")`, "externally_influenced_restricted", false},
		{"restricted", `v:=r.URL.Query().Get("document"); if len(v)>8{return}; Sink(v,"key")`, "", false},
		{"other-call", `Sink("{}","key"); Sink(r.URL.Query().Get("document"),"key")`, "application_fixed", true},
		{"same-source", `v:=r.URL.Query().Get("both"); Sink(v,v)`, "externally_chosen_unrestricted", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, _ := httpTestSession(t, prefix+tc.body+suffix)
			s.ClassShapes = true
			req.Condition.Control.SourceModel = "http_request_input"
			m := analyzeHTTPPath(t.Context(), s, req.Condition.Binding)
			if m.hit == nil || m.blocked != "" {
				t.Fatalf("missing fixture call: %s (%v)", m.blocked, m.chain)
			}
			frame := m.gjsonDocument(req, protocol.Evidence{}, true)
			got, _ := frame.Properties["gjson.processing.document_origin"].(string)
			consumed, _ := frame.Properties["gjson.processing.document_consumed"].(bool)
			if got != tc.origin || consumed != tc.consumed {
				t.Errorf("got origin %q, consumed %t", got, consumed)
			}
			if _, ok := m.gjsonDocument(req, protocol.Evidence{}, false).Properties["gjson.processing.document_consumed"]; ok {
				t.Error("consumption asserted for an unverified implementation")
			}
		})
	}
}
