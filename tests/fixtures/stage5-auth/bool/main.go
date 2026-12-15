package main

import (
	"encoding/json"
	"fmt"
	"net/textproto"
	"os"
	"runtime"
)

// Record the actual argument and return values at a check in this test app.
// The caller's physical line identifies its direct call site.
func record(args []string, result bool) {
	pc, _, _, _ := runtime.Caller(1)
	_, path, line, _ := runtime.Caller(2)
	observation := map[string]any{
		"run_id": os.Args[1], "instance_id": os.Args[2],
		"runtime_symbol": runtime.FuncForPC(pc).Name(), "file": path, "line": line,
		"arguments": args, "results": []any{result},
	}
	if err := json.NewEncoder(os.Stdout).Encode(observation); err != nil {
		panic(err)
	}
}

func CheckLabel(viewer, label, action string) bool {
	result := os.Args[6] == "open" && label != ""
	record([]string{viewer, label, action}, result)
	return result
}

func CheckOther(viewer, label, action string) bool {
	record([]string{viewer, label, action}, false)
	return false
}

func main() {
	if len(os.Args) != 8 {
		fmt.Fprintln(os.Stderr, "expected run, instance, viewer, label, action, policy and call")
		os.Exit(2)
	}
	if os.Args[7] == "other" {
		CheckOther(os.Args[3], os.Args[4], os.Args[5])
		return
	}
	headers := textproto.MIMEHeader{}
	headers.Set("X-Demo-Label", os.Args[4])
	CheckLabel(os.Args[3], headers.Get("X-Demo-Label"), os.Args[5])
}
