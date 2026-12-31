package model

import "time"

type Document struct {
	Version       string         `json:"version"`
	Collection    Collection     `json:"collection,omitempty"`
	Engagement    Engagement     `json:"engagement"`
	Assets        []Asset        `json:"assets"`
	Identities    []Identity     `json:"identities"`
	Evidence      []Evidence     `json:"evidence,omitempty"`
	Relationships []Relationship `json:"relationships"`
	EntryPoints   []string       `json:"entry_points"`
	Objectives    []string       `json:"objectives"`
}

type Collection struct {
	Collector   string    `json:"collector,omitempty"`
	CollectedAt time.Time `json:"collected_at,omitempty"`
	Limitations []string  `json:"limitations,omitempty"`
}

type Engagement struct {
	Name  string `json:"name"`
	Scope string `json:"scope,omitempty"`
}

type Asset struct {
	ID          string     `json:"id"`
	Name        string     `json:"name"`
	Type        string     `json:"type"`
	Criticality int        `json:"criticality"`
	External    bool       `json:"external,omitempty"`
	Notes       string     `json:"notes,omitempty"`
	Provenance  Provenance `json:"provenance,omitempty"`
}

type Provenance struct {
	Source     string    `json:"source,omitempty"`
	ObservedAt time.Time `json:"observed_at,omitempty"`
	Collector  string    `json:"collector,omitempty"`
	Method     string    `json:"method,omitempty"`
}

type Evidence struct {
	ID         string            `json:"id"`
	Kind       string            `json:"kind"`
	Source     string            `json:"source"`
	ObservedAt time.Time         `json:"observed_at"`
	Collector  string            `json:"collector,omitempty"`
	Subject    string            `json:"subject,omitempty"`
	Attributes map[string]string `json:"attributes,omitempty"`
}

type Identity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type Relationship struct {
	From         string   `json:"from"`
	To           string   `json:"to"`
	Kind         string   `json:"kind"`
	Confidence   int      `json:"confidence"`
	Evidence     []string `json:"evidence"`
	Notes        string   `json:"notes,omitempty"`
	Structural   bool     `json:"structural,omitempty"`
	PathEligible bool     `json:"path_eligible,omitempty"`
}
