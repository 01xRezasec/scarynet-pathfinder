package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"time"

	"github.com/01xRezasec/scarynet-pathfinder/internal/analyze"
	"github.com/01xRezasec/scarynet-pathfinder/internal/discovery"
	"github.com/01xRezasec/scarynet-pathfinder/internal/input"
	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
	"github.com/01xRezasec/scarynet-pathfinder/internal/passive"
	"github.com/01xRezasec/scarynet-pathfinder/internal/relationships"
	"github.com/01xRezasec/scarynet-pathfinder/internal/report"
	seedpkg "github.com/01xRezasec/scarynet-pathfinder/internal/seed"
)

var version = "dev"

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "version" || os.Args[1] == "--version") {
		fmt.Printf("ScaryNet PathFinder %s\n", version)
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "discover":
		runDiscover(os.Args[2:])
	case "seed-normalize":
		runSeedNormalize(os.Args[2:])
	case "passive-discover":
		runPassiveDiscover(os.Args[2:])
	case "observe-domain":
		runObserveDomain(os.Args[2:])
	case "import-observations":
		runImportObservations(os.Args[2:])
	case "network-discover":
		runNetworkDiscover(os.Args[2:])
	case "import-inventory":
		runImportInventory(os.Args[2:])
	case "import-passive":
		runImportPassive(os.Args[2:])
	case "inventory-assets":
		runInventoryAssets(os.Args[2:])
	case "import-relationships":
		runImportRelationships(os.Args[2:])
	case "analyze":
		runAnalyze(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func runSeedNormalize(args []string) {
	fs := flag.NewFlagSet("seed-normalize", flag.ExitOnError)
	inPath := fs.String("input", "", "Text file with one seed per line")
	scopePath := fs.String("scope", "", "JSON file containing explicitly approved scope")
	outPath := fs.String("output", "", "Normalized seed JSON output (stdout when omitted)")
	_ = fs.Parse(args)
	if *inPath == "" {
		fatalIf(fmt.Errorf("--input is required"))
	}
	values, err := seedpkg.LoadLines(*inPath)
	fatalIf(err)
	scope := seedpkg.Scope{}
	if *scopePath != "" {
		raw, readErr := os.ReadFile(*scopePath)
		fatalIf(readErr)
		fatalIf(json.Unmarshal(raw, &scope))
	}
	doc, err := seedpkg.Normalize(values, scope)
	fatalIf(err)
	data, err := json.MarshalIndent(doc, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runDiscover(args []string) {
	fs := flag.NewFlagSet("discover", flag.ExitOnError)
	outPath := fs.String("output", "", "Inventory JSON output (stdout when omitted)")
	_ = fs.Parse(args)
	inventory, err := discovery.Collect()
	fatalIf(err)
	data, err := json.MarshalIndent(inventory, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runInventoryAssets(args []string) {
	fs := flag.NewFlagSet("inventory-assets", flag.ExitOnError)
	inPath := fs.String("input", "", "Path to discovery inventory JSON")
	_ = fs.Parse(args)
	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "error: --input is required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*inPath)
	fatalIf(err)
	var inventory discovery.Inventory
	fatalIf(json.Unmarshal(raw, &inventory))
	if inventory.SchemaVersion != "1" || inventory.Hostname == "" {
		fatalIf(fmt.Errorf("unsupported or incomplete inventory document"))
	}
	for _, id := range discovery.AssetIDs(inventory) {
		fmt.Println(id)
	}
}

func runPassiveDiscover(args []string) {
	fs := flag.NewFlagSet("passive-discover", flag.ExitOnError)
	inPath := fs.String("input", "", "Text file with domain or URL seeds")
	scopePath := fs.String("scope", "", "JSON file containing explicitly approved scope")
	outPath := fs.String("output", "passive-inventory.json", "Passive inventory JSON output")
	timeout := fs.Duration("timeout", 45*time.Second, "Overall collection timeout")
	_ = fs.Parse(args)
	if *inPath == "" || *scopePath == "" {
		fatalIf(fmt.Errorf("--input and --scope are required; passive discovery requires an explicit authorization scope"))
	}
	if *timeout < time.Second || *timeout > 5*time.Minute {
		fatalIf(fmt.Errorf("--timeout must be between 1s and 5m"))
	}
	values, err := seedpkg.LoadLines(*inPath)
	fatalIf(err)
	raw, err := os.ReadFile(*scopePath)
	fatalIf(err)
	var scope seedpkg.Scope
	fatalIf(json.Unmarshal(raw, &scope))
	normalized, err := seedpkg.Normalize(values, scope)
	fatalIf(err)
	domains := make([]string, 0, len(normalized.Seeds))
	for _, item := range normalized.Seeds {
		if !item.InScope {
			continue
		}
		switch item.Kind {
		case "domain":
			domains = append(domains, item.Normalized)
		case "url":
			u, parseErr := url.Parse(item.Normalized)
			fatalIf(parseErr)
			domains = append(domains, u.Hostname())
		}
	}
	if len(domains) == 0 {
		fatalIf(fmt.Errorf("no in-scope domain or URL seeds; IP, CIDR, ASN and organization labels are not queried by this collector"))
	}
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result, discoverErr := passive.Discover(ctx, domains)
	// Preserve the diagnostic inventory even when discovery found no names or
	// the CT source was unavailable. The non-zero exit still signals an
	// incomplete collection after the report has been written.
	data, err := json.MarshalIndent(result, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
	fatalIf(discoverErr)
}

func runObserveDomain(args []string) {
	fs := flag.NewFlagSet("observe-domain", flag.ExitOnError)
	inPath := fs.String("input", "", "Text file containing explicitly approved domain or URL seeds")
	scopePath := fs.String("scope", "", "JSON file containing explicitly approved scope")
	outPath := fs.String("output", "domain-observation.json", "DNS/TLS/HTTP observation JSON output")
	timeout := fs.Duration("timeout", 20*time.Second, "Overall observation timeout")
	_ = fs.Parse(args)
	if *inPath == "" || *scopePath == "" {
		fatalIf(fmt.Errorf("--input and --scope are required; observations require explicit authorization scope"))
	}
	if *timeout < time.Second || *timeout > time.Minute {
		fatalIf(fmt.Errorf("--timeout must be between 1s and 1m"))
	}
	values, err := seedpkg.LoadLines(*inPath)
	fatalIf(err)
	raw, err := os.ReadFile(*scopePath)
	fatalIf(err)
	var scope seedpkg.Scope
	fatalIf(json.Unmarshal(raw, &scope))
	normalized, err := seedpkg.Normalize(values, scope)
	fatalIf(err)
	seen := map[string]bool{}
	observations := make([]passive.DomainObservation, 0, len(normalized.Seeds))
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	for _, item := range normalized.Seeds {
		if !item.InScope {
			continue
		}
		key := item.Normalized
		if seen[key] {
			continue
		}
		seen[key] = true
		var observation passive.DomainObservation
		var observeErr error
		switch item.Kind {
		case "domain":
			observation, observeErr = passive.ObserveDomain(ctx, item.Normalized)
		case "url":
			observation, observeErr = passive.ObserveURL(ctx, item.Normalized)
		default:
			continue
		}
		fatalIf(observeErr)
		observations = append(observations, observation)
	}
	if len(observations) == 0 {
		fatalIf(fmt.Errorf("no explicitly approved in-scope domain or URL seed was provided"))
	}
	data, err := json.MarshalIndent(observations, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runNetworkDiscover(args []string) {
	fs := flag.NewFlagSet("network-discover", flag.ExitOnError)
	inPath := fs.String("input", "", "Text file with IP, CIDR or ASN seeds")
	scopePath := fs.String("scope", "", "JSON file containing explicitly approved scope")
	outPath := fs.String("output", "network-inventory.json", "Network inventory JSON output")
	timeout := fs.Duration("timeout", 45*time.Second, "Overall collection timeout")
	_ = fs.Parse(args)
	if *inPath == "" || *scopePath == "" {
		fatalIf(fmt.Errorf("--input and --scope are required; network discovery requires explicit authorization scope"))
	}
	if *timeout < time.Second || *timeout > 5*time.Minute {
		fatalIf(fmt.Errorf("--timeout must be between 1s and 5m"))
	}
	values, err := seedpkg.LoadLines(*inPath)
	fatalIf(err)
	raw, err := os.ReadFile(*scopePath)
	fatalIf(err)
	var scope seedpkg.Scope
	fatalIf(json.Unmarshal(raw, &scope))
	normalized, err := seedpkg.Normalize(values, scope)
	fatalIf(err)
	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	result, err := passive.DiscoverNetwork(ctx, normalized.Seeds)
	fatalIf(err)
	data, err := json.MarshalIndent(result, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runImportInventory(args []string) {
	fs := flag.NewFlagSet("import-inventory", flag.ExitOnError)
	inPath := fs.String("input", "", "Path to discovery inventory JSON")
	outPath := fs.String("output", "engagement.json", "Graph document output")
	objective := fs.String("objective", "", "Objective asset ID from the normalized inventory")
	_ = fs.Parse(args)
	if *inPath == "" || *objective == "" {
		fmt.Fprintln(os.Stderr, "error: --input and --objective are required")
		os.Exit(2)
	}
	raw, err := os.ReadFile(*inPath)
	fatalIf(err)
	var inventory discovery.Inventory
	fatalIf(json.Unmarshal(raw, &inventory))
	if inventory.SchemaVersion != "1" || inventory.Hostname == "" || inventory.Collector == "" {
		fatalIf(fmt.Errorf("unsupported or incomplete inventory document"))
	}
	doc, err := discovery.BuildGraph(inventory, *objective)
	fatalIf(err)
	data, err := json.MarshalIndent(doc, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runImportPassive(args []string) {
	fs := flag.NewFlagSet("import-passive", flag.ExitOnError)
	inPath := fs.String("input", "", "Path to passive discovery JSON")
	outPath := fs.String("output", "engagement.json", "Graph document output")
	entryPoint := fs.String("entry-point", "", "Entry hostname ID (hostname/example.com)")
	objective := fs.String("objective", "", "Objective asset ID (hostname/... or ip/...)")
	name := fs.String("name", "Passive external exposure review", "Engagement name")
	networkPath := fs.String("network", "", "Optional network-inventory JSON to merge into the same graph")
	_ = fs.Parse(args)
	if *inPath == "" || *entryPoint == "" || *objective == "" {
		fatalIf(fmt.Errorf("--input, --entry-point and --objective are required"))
	}
	raw, err := os.ReadFile(*inPath)
	fatalIf(err)
	var result passive.Result
	fatalIf(json.Unmarshal(raw, &result))
	var doc model.Document
	if *networkPath != "" {
		networkRaw, readErr := os.ReadFile(*networkPath)
		fatalIf(readErr)
		var networkResult passive.NetworkResult
		fatalIf(json.Unmarshal(networkRaw, &networkResult))
		doc, err = passive.BuildCombinedGraph(result, networkResult, *name, *entryPoint, *objective)
	} else {
		doc, err = passive.BuildGraph(result, *name, *entryPoint, *objective)
	}
	fatalIf(err)
	data, err := json.MarshalIndent(doc, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runImportObservations(args []string) {
	fs := flag.NewFlagSet("import-observations", flag.ExitOnError)
	inPath := fs.String("input", "", "Existing approved-scope engagement graph JSON")
	observationsPath := fs.String("observations", "", "DNS/TLS/HTTP observation JSON")
	outPath := fs.String("output", "observed-engagement.json", "Enriched graph output")
	_ = fs.Parse(args)
	if *inPath == "" || *observationsPath == "" {
		fatalIf(fmt.Errorf("--input and --observations are required"))
	}
	doc, err := input.Load(*inPath)
	fatalIf(err)
	raw, err := os.ReadFile(*observationsPath)
	fatalIf(err)
	var observations []passive.DomainObservation
	fatalIf(json.Unmarshal(raw, &observations))
	fatalIf(passive.ImportDomainObservations(&doc, observations))
	fatalIf(input.Validate(doc))
	data, err := json.MarshalIndent(doc, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runImportRelationships(args []string) {
	fs := flag.NewFlagSet("import-relationships", flag.ExitOnError)
	inPath := fs.String("input", "", "Existing engagement graph JSON")
	assertionsPath := fs.String("assertions", "", "Reviewed relationship assertion bundle JSON")
	evidenceDir := fs.String("evidence-dir", "", "Directory containing sanitized evidence artifacts")
	outPath := fs.String("output", "enriched-engagement.json", "Enriched graph output")
	_ = fs.Parse(args)
	if *inPath == "" || *assertionsPath == "" || *evidenceDir == "" {
		fatalIf(fmt.Errorf("--input, --assertions and --evidence-dir are required"))
	}
	doc, err := input.Load(*inPath)
	fatalIf(err)
	bundle, err := relationships.Load(*assertionsPath)
	fatalIf(err)
	fatalIf(relationships.Apply(&doc, bundle, *evidenceDir))
	fatalIf(input.Validate(doc))
	data, err := json.MarshalIndent(doc, "", "  ")
	fatalIf(err)
	writeOutput(*outPath, append(data, '\n'))
}

func runAnalyze(args []string) {
	fs := flag.NewFlagSet("analyze", flag.ExitOnError)
	inPath := fs.String("input", "", "Path to engagement JSON")
	format := fs.String("format", "text", "Output format: text, json, html")
	outPath := fs.String("output", "", "Output file (stdout when omitted)")
	maxPaths := fs.Int("max-paths", 100, "Maximum candidate paths per objective (1-10000)")
	maxDepth := fs.Int("max-depth", 12, "Maximum relationship transitions (1-64)")
	_ = fs.Parse(args)
	if *inPath == "" {
		fmt.Fprintln(os.Stderr, "error: --input is required")
		os.Exit(2)
	}
	if *maxPaths < 1 || *maxPaths > 10000 || *maxDepth < 1 || *maxDepth > 64 {
		fmt.Fprintln(os.Stderr, "error: max-paths must be 1..10000 and max-depth must be 1..64")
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
		data, err = report.HTML(doc, result)
	case "text":
		data = []byte(report.Text(result))
	default:
		fatalIf(fmt.Errorf("unsupported format %q; use text, json or html", *format))
	}
	fatalIf(err)
	writeOutput(*outPath, data)
}

func writeOutput(path string, data []byte) {
	var err error
	if path == "" {
		_, err = os.Stdout.Write(data)
	} else {
		err = os.WriteFile(filepath.Clean(path), data, 0600)
	}
	fatalIf(err)
}

func usage() {
	fmt.Fprintln(os.Stderr, "ScaryNet PathFinder - Red Team Attack Path & Exposure Analyzer")
	fmt.Fprintln(os.Stderr, "Usage:")
	fmt.Fprintln(os.Stderr, "  pathfinder version")
	fmt.Fprintln(os.Stderr, "  pathfinder discover [--output inventory.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder seed-normalize --input seeds.txt [--scope scope.json] [--output seeds.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder passive-discover --input seeds.txt --scope scope.json [--output inventory.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder observe-domain --input seeds.txt --scope scope.json [--output observations.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder import-observations --input engagement.json --observations observations.json [--output observed-engagement.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder inventory-assets --input inventory.json")
	fmt.Fprintln(os.Stderr, "  pathfinder import-inventory --input inventory.json --objective ASSET_ID [--output engagement.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder import-passive --input passive-inventory.json --entry-point hostname/example.com --objective ip/v4-c000020a [--network network-inventory.json] [--output engagement.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder import-relationships --input engagement.json --assertions assertions.json --evidence-dir ./evidence [--output enriched.json]")
	fmt.Fprintln(os.Stderr, "  pathfinder analyze --input engagement.json [--format text|json|html] [--output file]")
}

func fatalIf(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
