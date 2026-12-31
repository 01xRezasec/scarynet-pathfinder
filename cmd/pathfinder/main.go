package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
	"github.com/01xRezasec/scarynet-pathfinder/internal/report"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("ScaryNet PathFinder %s\\n", version)
		return
	}
	if len(os.Args) < 2 || os.Args[1] != "analyze" {
		usage()
		os.Exit(2)
	}

	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	inPath := fs.String("input", "", "Path to engagement JSON")
	format := fs.String("format", "text", "Output format: text, json, html")
	outPath := fs.String("output", "", "Output file (stdout when omitted)")
	maxPaths := fs.Int("max-paths", 100, "Maximum candidate paths per objective (1-10000)")
	maxDepth := fs.Int("max-depth", 12, "Maximum relationship transitions (1-64)")
	_ = fs.Parse(os.Args[2:])

	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "error: --input is required")
		os.Exit(2)
	}
	if *maxPaths < 1 || *maxPaths > 10000 || *maxDepth < 1 || *maxDepth > 64 {
		fmt.Fprintln(os.Stderr, "error: max-paths must be 1..10000 and max-depth 1..64")
		os.Exit(2)
	}

	doc, err := input.Load(*inPath)
	fatalIf(err)
	result, err := analyze.Run(doc, analyze.Options{MaxPaths: *maxPaths, MaxDepth: *maxDepth})
	fatalIf(err)

	var data []byte
	switch *format {
	case "json":
		data, err = json.MarshalIndent(result, "", "  ")
	case "html":
		data, err = report.HTML(result)
	case "text":
		data = []byte(report.Text(result))
	default:
		fmt.Fprintln(os.Stderr, "error: unsupported format; use text, json or html")
		os.Exit(2)
	}
	fatalIf(err)

	if *outPath == "" {
		_, err = os.Stdout.Write(data)
	} else {
		err = os.WriteFile(filepath.Clean(*outPath), data, 0600)
	}
	fatalIf(err)
}

func usage() {
	fmt.Fprintln(os.Stderr, "ScaryNet PathFinder - Red Team Attack Path & Exposure Analyzer")
	fmt.Fprintln(os.Stderr, "Usage: pathfinder version | analyze --input engagement.json [--format text|json|html] [--output file]")
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
