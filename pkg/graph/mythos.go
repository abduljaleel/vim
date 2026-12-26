package graph

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
)

// MythosReport is the JSON document emitted by a Mythos discovery run.
// Mythos finds vulnerabilities in upstream code; VIM ingests the report and
// traces each finding across the inheritance graph.
//
// Example:
//
//	{
//	  "source": "mythos",
//	  "generated": "2026-05-27T12:00:00Z",
//	  "findings": [
//	    {
//	      "id": "MYTHOS-2026-0001",
//	      "severity": "critical",
//	      "summary": "Heap overflow in header length parser",
//	      "target": { "purl": "pkg:github/upstream/libparse@v1.2.0",
//	                  "path": "upstream/parse.go" }
//	    }
//	  ]
//	}
type MythosReport struct {
	Source    string          `json:"source"`
	Generated string          `json:"generated,omitempty"`
	Findings  []MythosFinding `json:"findings"`

	// Skipped lists findings that could not be used, and why.
	Skipped []SkippedFinding `json:"-"`
	// Warnings lists problems that did not stop a finding being used, such as
	// fields VIM does not know.
	Warnings []string `json:"-"`
}

// SkippedFinding is a finding left out of the graph.
type SkippedFinding struct {
	ID     string // the finding's id, or "finding N" (1-based) if it has none
	Reason string
}

// MythosFinding is a single vulnerability discovered by Mythos.
type MythosFinding struct {
	ID       string       `json:"id"`
	Severity string       `json:"severity"`
	Summary  string       `json:"summary"`
	Target   MythosTarget `json:"target"`
}

// MythosTarget identifies the code unit a finding was discovered in. Either
// SWHID (already computed) or Path (a file VIM will hash, resolved relative to
// the corpus root) must be set; SWHID wins when both are present. PURL is
// optional extrinsic package context.
type MythosTarget struct {
	PURL  string `json:"purl,omitempty"`
	Path  string `json:"path,omitempty"`
	SWHID string `json:"swhid,omitempty"`
}

// ParseMythosReport decodes a Mythos report. A finding that cannot be used (no
// ID, no resolvable target, wrong types) is recorded in Skipped, and unknown
// fields are recorded in Warnings, so one bad entry does not hide the others.
// It fails only if the report is not valid JSON or no finding is usable.
func ParseMythosReport(r io.Reader) (*MythosReport, error) {
	var raw json.RawMessage
	if err := json.NewDecoder(r).Decode(&raw); err != nil {
		return nil, fmt.Errorf("decoding Mythos report: %w", err)
	}
	var envelope struct {
		Source    string            `json:"source"`
		Generated string            `json:"generated"`
		Findings  []json.RawMessage `json:"findings"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		return nil, fmt.Errorf("decoding Mythos report: %w", err)
	}
	if len(envelope.Findings) == 0 {
		return nil, fmt.Errorf("no findings in Mythos report")
	}

	report := &MythosReport{Source: envelope.Source, Generated: envelope.Generated}
	if report.Source == "" {
		report.Source = "mythos"
	}
	for _, field := range unknownFields(raw, "source", "generated", "findings") {
		report.Warnings = append(report.Warnings, fmt.Sprintf("ignored unknown field %q", field))
	}

	for i, rawFinding := range envelope.Findings {
		var f MythosFinding
		err := json.Unmarshal(rawFinding, &f)
		label := f.ID
		if label == "" {
			label = fmt.Sprintf("finding %d", i+1)
		}
		switch {
		case err != nil:
			report.Skip(label, err.Error())
			continue
		case f.ID == "":
			report.Skip(label, "no id")
			continue
		case f.Target.SWHID == "" && f.Target.Path == "":
			report.Skip(label, "target needs a swhid or a path")
			continue
		}

		unknown := unknownFields(rawFinding, "id", "severity", "summary", "target")
		var nested struct {
			Target json.RawMessage `json:"target"`
		}
		if err := json.Unmarshal(rawFinding, &nested); err == nil {
			for _, field := range unknownFields(nested.Target, "purl", "path", "swhid") {
				unknown = append(unknown, "target."+field)
			}
		}
		for _, field := range unknown {
			report.Warnings = append(report.Warnings, fmt.Sprintf("%s: ignored unknown field %q", label, field))
		}
		report.Findings = append(report.Findings, f)
	}

	if len(report.Findings) == 0 {
		return nil, report.NoneUsable()
	}
	return report, nil
}

// Skip records a finding that cannot be used.
func (r *MythosReport) Skip(id, reason string) {
	r.Skipped = append(r.Skipped, SkippedFinding{ID: id, Reason: reason})
}

// NoneUsable returns an error listing why every finding was skipped.
func (r *MythosReport) NoneUsable() error {
	reasons := make([]string, 0, len(r.Skipped))
	for _, s := range r.Skipped {
		reasons = append(reasons, s.ID+": "+s.Reason)
	}
	return fmt.Errorf("no usable findings in Mythos report: %s", strings.Join(reasons, "; "))
}

// unknownFields returns the sorted keys of a JSON object that are not in known.
// Like encoding/json, it ignores case when matching names.
func unknownFields(object json.RawMessage, known ...string) []string {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(object, &fields); err != nil {
		return nil
	}
	var unknown []string
	for name := range fields {
		isKnown := false
		for _, k := range known {
			isKnown = isKnown || strings.EqualFold(name, k)
		}
		if !isKnown {
			unknown = append(unknown, name)
		}
	}
	sort.Strings(unknown)
	return unknown
}
