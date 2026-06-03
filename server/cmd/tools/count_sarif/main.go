package main

import (
	"encoding/json"
	"fmt"
	"os"

	"mws-ai-dev-server/internal/sarif"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("usage: count_sarif <path>")
		os.Exit(2)
	}
	b, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var rep sarif.Report
	if err := json.Unmarshal(b, &rep); err != nil {
		panic(err)
	}
	findings, err := sarif.Normalize(rep)
	if err != nil {
		panic(err)
	}
	fmt.Println("runs:", len(rep.Runs))
	if len(rep.Runs) > 0 {
		total := len(rep.Runs[0].Results)
		withLoc := 0
		withStart := 0
		for _, r := range rep.Runs[0].Results {
			if len(r.Locations) > 0 {
				withLoc++
				if r.Locations[0].PhysicalLocation.Region.StartLine > 0 {
					withStart++
				}
			}
		}
		fmt.Println("results_in_file:", total)
		fmt.Println("results_with_locations:", withLoc)
		fmt.Println("results_with_startLine:", withStart)

		if total > 30 {
			// Inspect a later item to see if props parsing differs.
			r := rep.Runs[0].Results[30]
			fmt.Println("sample30_ruleId:", r.RuleID)
			fmt.Println("sample30_message:", r.Message.Text)
			fmt.Println("sample30_locations:", len(r.Locations))
			if len(r.Locations) > 0 {
				fmt.Println("sample30_uri:", r.Locations[0].PhysicalLocation.ArtifactLocation.URI)
				fmt.Println("sample30_startLine:", r.Locations[0].PhysicalLocation.Region.StartLine)
			}
			fmt.Println("sample30_properties_len:", len(r.Properties))
			fmt.Println("sample30_properties_prefix:", string(r.Properties)[:min(120, len(r.Properties))])
		}
	}
	fmt.Println("normalized_findings:", len(findings))
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

