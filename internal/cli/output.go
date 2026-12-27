package cli

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"
	"unicode"

	"github.com/thanhan92f1/secheaders"
)

// sanitize replaces control characters so that hostile header values cannot
// inject terminal escape sequences or break the table layout.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return '?'
		}
		return r
	}, s)
}

func writeText(w io.Writer, targets []target) error {
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	for i, t := range targets {
		if i > 0 {
			fmt.Fprintln(tw)
		}
		fmt.Fprintln(tw, sanitize(t.name))
		if t.err != nil {
			fmt.Fprintf(tw, "  error: %s\n", sanitize(t.err.Error()))
			continue
		}
		r := t.result
		if r.FinalURL != "" && r.FinalURL != r.Target {
			fmt.Fprintf(tw, "  final URL: %s\n", sanitize(r.FinalURL))
		}
		if r.StatusCode != 0 {
			fmt.Fprintf(tw, "  status: %d\n", r.StatusCode)
		}
		if r.HTTPRedirect != "" {
			fmt.Fprintf(tw, "  http->https redirect: %s\n", r.HTTPRedirect)
		}
		fmt.Fprintf(tw, "  grade: %s (score %d/100)\n", r.Grade, r.Score)
		if len(r.Findings) == 0 {
			fmt.Fprintln(tw, "  no findings")
			continue
		}
		for _, f := range r.Findings {
			penalty := "0"
			if f.Penalty > 0 {
				penalty = fmt.Sprintf("-%d", f.Penalty)
			}
			fmt.Fprintf(tw, "  %s\t%s\t%s\t%s\n", strings.ToUpper(string(f.Severity)), penalty, f.Rule, sanitize(f.Message))
			if f.Value != "" {
				fmt.Fprintf(tw, "  \t\t\tvalue: %s\n", sanitize(f.Value))
			}
		}
	}
	return tw.Flush()
}

type jsonError struct {
	Target string `json:"target"`
	Error  string `json:"error"`
}

type jsonDoc struct {
	Generator string               `json:"generator"`
	Results   []*secheaders.Result `json:"results"`
	Errors    []jsonError          `json:"errors,omitempty"`
}

func writeJSON(w io.Writer, targets []target) error {
	doc := jsonDoc{Generator: "secheaders " + Version, Results: []*secheaders.Result{}}
	for _, t := range targets {
		if t.err != nil {
			doc.Errors = append(doc.Errors, jsonError{Target: t.name, Error: t.err.Error()})
			continue
		}
		if t.result.Findings == nil {
			t.result.Findings = []secheaders.Finding{}
		}
		doc.Results = append(doc.Results, t.result)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// SARIF 2.1.0 subset, see https://docs.oasis-open.org/sarif/sarif/v2.1.0/.
type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	Version        string      `json:"version"`
	InformationURI string      `json:"informationUri"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID                   string         `json:"id"`
	Name                 string         `json:"name"`
	ShortDescription     sarifText      `json:"shortDescription"`
	Help                 sarifText      `json:"help"`
	HelpURI              string         `json:"helpUri,omitempty"`
	DefaultConfiguration sarifConfig    `json:"defaultConfiguration"`
	Properties           sarifRuleProps `json:"properties"`
}

type sarifConfig struct {
	Level string `json:"level"`
}

type sarifRuleProps struct {
	Tags             []string `json:"tags"`
	SecuritySeverity string   `json:"security-severity"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation sarifPhysical `json:"physicalLocation"`
}

type sarifPhysical struct {
	ArtifactLocation sarifArtifact `json:"artifactLocation"`
	Region           sarifRegion   `json:"region"`
}

type sarifArtifact struct {
	URI string `json:"uri"`
}

type sarifRegion struct {
	StartLine int `json:"startLine"`
}

var sarifLevel = map[secheaders.Severity]string{
	secheaders.High:   "error",
	secheaders.Medium: "warning",
	secheaders.Low:    "note",
	secheaders.Info:   "note",
}

// securitySeverity feeds GitHub's critical/high/medium/low classification.
var securitySeverity = map[secheaders.Severity]string{
	secheaders.High:   "7.5",
	secheaders.Medium: "5.0",
	secheaders.Low:    "3.0",
	secheaders.Info:   "0.0",
}

// writeSARIF reports every finding that costs points; informational
// findings are left out so that code scanning only shows actionable alerts.
// Targets that could not be checked are not represented.
func writeSARIF(w io.Writer, targets []target) error {
	all := secheaders.Rules()
	index := make(map[string]int, len(all))
	driver := sarifDriver{
		Name:           "secheaders",
		Version:        Version,
		InformationURI: "https://github.com/thanhan92f1/secheaders",
	}
	for i, r := range all {
		index[r.ID] = i
		rule := sarifRule{
			ID:                   r.ID,
			Name:                 ruleName(r.ID),
			ShortDescription:     sarifText{Text: r.Title},
			Help:                 sarifText{Text: r.Help},
			DefaultConfiguration: sarifConfig{Level: sarifLevel[r.Severity]},
			Properties: sarifRuleProps{
				Tags:             []string{"security", "http-headers"},
				SecuritySeverity: securitySeverity[r.Severity],
			},
		}
		if strings.HasPrefix(r.Help, "https://") {
			rule.HelpURI = r.Help
		}
		driver.Rules = append(driver.Rules, rule)
	}
	run := sarifRun{Tool: sarifTool{Driver: driver}, Results: []sarifResult{}}
	for _, t := range targets {
		if t.err != nil {
			continue
		}
		for _, f := range t.result.Findings {
			if f.Penalty == 0 {
				continue
			}
			msg := t.name + ": " + f.Message
			if f.Value != "" {
				msg += " (value: " + f.Value + ")"
			}
			sum := sha256.Sum256([]byte(t.name + "\x00" + f.Rule + "\x00" + f.Message))
			loc := sarifLocation{PhysicalLocation: sarifPhysical{
				ArtifactLocation: sarifArtifact{URI: t.name},
				Region:           sarifRegion{StartLine: 1},
			}}
			run.Results = append(run.Results, sarifResult{
				RuleID:              f.Rule,
				RuleIndex:           index[f.Rule],
				Level:               sarifLevel[f.Severity],
				Message:             sarifText{Text: msg},
				Locations:           []sarifLocation{loc},
				PartialFingerprints: map[string]string{"secheaders/v1": hex.EncodeToString(sum[:16])},
			})
		}
	}
	doc := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs:    []sarifRun{run},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}

// ruleName turns "csp-unsafe-inline" into "CspUnsafeInline" as SARIF
// recommends for rule names.
func ruleName(id string) string {
	var b strings.Builder
	for _, part := range strings.Split(id, "-") {
		if part != "" {
			b.WriteString(strings.ToUpper(part[:1]) + part[1:])
		}
	}
	return b.String()
}

func writeSARIFFile(name string, targets []target) error {
	f, err := os.Create(name)
	if err != nil {
		return err
	}
	if err := writeSARIF(f, targets); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}
