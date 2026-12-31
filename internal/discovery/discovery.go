package discovery

import "time"

// Inventory records what a collector directly observed. It does not claim to
// represent every asset in an organization.
type Inventory struct {
	SchemaVersion string        `json:"schema_version"`
	Collector     string        `json:"collector"`
	CollectedAt   time.Time     `json:"collected_at"`
	Hostname      string        `json:"hostname"`
	Platform      string        `json:"platform"`
	Kernel        string        `json:"kernel,omitempty"`
	Architecture  string        `json:"architecture"`
	Interfaces    []Interface   `json:"interfaces"`
	Routes        []Route       `json:"routes"`
	Listeners     []Listener    `json:"listeners"`
	Processes     []Process     `json:"processes"`
	Limitations   []string      `json:"limitations"`
}

type Interface struct {
	Name       string   `json:"name"`
	MAC        string   `json:"mac,omitempty"`
	Flags      []string `json:"flags,omitempty"`
	Addresses  []string `json:"addresses"`
}

type Route struct {
	Destination string `json:"destination"`
	Gateway     string `json:"gateway,omitempty"`
	Interface   string `json:"interface,omitempty""
}

type Listener struct {
	Protocol string `json:"protocol"`
	Address  string `json:"address"`
	Port     uint16 `json:"port"`
	State    string `json:"state,omitempty"`
}

type Process struct {
	PID  int    `json:"pid"`
	Name string `json:"name"`
}

// Collect is implemented by the platform-specific collector.
func Collect() (Inventory, error) {
	return collect()
}
