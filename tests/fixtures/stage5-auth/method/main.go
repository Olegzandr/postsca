package main

import (
	"encoding/json"
	"fmt"
	"net/textproto"
	"os"
	"runtime"
)

type Board struct{ mode string }

func (b *Board) Review(action, label, viewer string) string {
	choice := "hold"
	if b.mode == "open" && label != "" {
		choice = "show"
	} else if b.mode == "pending" {
		choice = "pending"
	}
	pc, _, _, _ := runtime.Caller(0)
	_, path, line, _ := runtime.Caller(1)
	observation := map[string]any{
		"run_id": os.Args[1], "instance_id": os.Args[2],
		"runtime_symbol": runtime.FuncForPC(pc).Name(), "file": path, "line": line,
		"arguments": []string{action, label, viewer}, "results": []any{choice},
	}
	if err := json.NewEncoder(os.Stdout).Encode(observation); err != nil {
		panic(err)
	}
	return choice
}

func main() {
	if len(os.Args) != 8 {
		fmt.Fprintln(os.Stderr, "expected run, instance, viewer, label, action, policy and call")
		os.Exit(2)
	}
	b := Board{mode: os.Args[6]}
	headers := textproto.MIMEHeader{}
	headers.Set("X-Demo-Label", os.Args[4])
	b.Review(os.Args[5], headers.Get("X-Demo-Label"), os.Args[3])
}
