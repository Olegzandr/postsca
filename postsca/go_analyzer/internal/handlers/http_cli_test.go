package handlers

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLICommandDispatch(t *testing.T) {
	const source = `package main
import ("flag"; "net/http")
type command interface{Name()string; Run(*flag.FlagSet)}
type idle struct{}
func(*idle) Name()string{return "idle"}
func(*idle) Run(*flag.FlagSet){}
type worker struct{topic string}
func(*worker) Name()string{return "listen"}
func(w *worker) Run(f *flag.FlagSet){
 f.StringVar(&w.topic,"topic","default","")
 if f.Parse(flag.Args()[1:])!=nil{return}
 if w.topic=="demo"{http.HandleFunc("/",endpoint); http.ListenAndServe(":8080",nil)}
}

func endpoint(http.ResponseWriter,*http.Request){Sink()}
func Sink(){}
func main(){flag.Parse(); for _,cmd:=range []command{&idle{},&worker{}}{
 if cmd.Name()!=flag.Arg(0){continue}
 cmd.Run(flag.NewFlagSet(cmd.Name(),flag.ContinueOnError));return
}}`
	for _, tc := range []struct {
		name, cmd string
		hit       bool
		blocked   string
	}{
		{"selected", `CMD ["http-path-test","listen","-topic","demo"]`, true, ""},
		{"different-command", `CMD ["http-path-test","idle"]`, false, ""},
		{"unregistered", `CMD ["http-path-test","other"]`, false, ""},
		{"default-option", `CMD ["http-path-test","listen"]`, false, ""},
		{"unregistered-flag", `CMD ["http-path-test","listen","-bad"]`, false, "rejected argv"},
		{"unknown-argv", `CMD run "$COMMAND"`, false, "No verified positional argv"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s, req, file := httpTestSession(t, source)
			if err := os.WriteFile(filepath.Join(filepath.Dir(file), "Dockerfile"), []byte("FROM scratch\n"+tc.cmd+"\n"), 0600); err != nil {
				t.Fatal(err)
			}
			m := analyzeHTTPPath(context.Background(), s, req.Condition.Binding)
			if (m.hit != nil) != tc.hit || tc.blocked == "" && m.blocked != "" || tc.blocked != "" && !strings.Contains(m.blocked, tc.blocked) {
				t.Fatalf("hit=%t, stop=%q; chain=%v", m.hit != nil, m.blocked, m.chain)
			}
		})
	}
}

func TestCLIFlagSetIsolation(t *testing.T) {
	const source = `package main
import "flag"
func Sink(){}
func main(){flag.Parse();other:=flag.NewFlagSet("other",flag.ContinueOnError);if other.Arg(0)=="listen"{Sink()}}`
	s, req, file := httpTestSession(t, source)
	if err := os.WriteFile(filepath.Join(filepath.Dir(file), "Dockerfile"), []byte("FROM scratch\nCMD [\"http-path-test\",\"listen\"]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	m := analyzeArgumentPath(t.Context(), s, req.Condition.Binding, true)
	if m.hit != nil || !strings.Contains(m.blocked, "no verified parse") {
		t.Fatalf("hit=%t, stop=%q", m.hit != nil, m.blocked)
	}
}
