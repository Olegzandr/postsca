// snapshot-review records real registry checks before and after a source edit.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"

	"example.org/postsca-go-analyzer/internal/snapshotreview"
)

func main() {
	output := flag.String("out", "", "fresh output directory for source snapshots and responses")
	flag.Parse()
	if *output == "" || flag.NArg() != 0 {
		fmt.Fprintln(os.Stderr, "usage: snapshot-review --out <fresh-directory>")
		os.Exit(2)
	}
	report, err := snapshotreview.RunAll(context.Background(), *output)
	if encodeErr := json.NewEncoder(os.Stdout).Encode(report); encodeErr != nil {
		fmt.Fprintln(os.Stderr, encodeErr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
