package model

type Document struct {
	Version       string         `json:"version"`
	Engagement    Engagement     `json:"engagement"`
	Assets         []Asset        `json:"assets"`
	Identities     []Identity     `json:"identities"`
	Relationships  []Relationship `json:"relationships"`
	EntryPoints    []string       `json:"entry_points"`
	Objectives     []string       `json:"objectives"`
}

type Engagement struct {
	Name  string `json:"name"`
	Scope string `json:"scope,omitempty"`
}

type Asset struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Type        string `json:"type"`
	Criticality int    `json:"criticality"`
	External    bool   `json:"external,omitempty"`
	Notes       string `json:"notes,omitempty"`
}

type Identity struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Kind string `json:"kind"`
}

type Relationship struct {
	From       string   `json:"from"`
	To         string   `json:"to"`
	Kind       string   `json:"kind"`
	Confidence int      `json:"confidence"`
	Evidence   []string `json:"evidence"`
	Notes      string   `json:"notes,omitempty"`
}
