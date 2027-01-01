package analyze

import (
	"fmt"
	"math"
	"sort"

	"github.com/01xRezasec/scarynet-pathfinder/internal/model"
)

type Options struct {
	MaxPaths int
	MaxDepth int
}

type Step struct {
	From       string
	To         string
	Kind       string
	Confidence int
	Evidence   []string
	Notes      string
}

type Path struct {
	EntryPoint string
	Objective  string
	Nodes      []string
	Steps      []Step
	Score      int
	Confidence int
}

type Result struct {
	Engagement     string
	Paths          []Path
	AlreadyReached []string
	Unreachable    []string
	NodeLabels     map[string]string
	Nodes          int
	Relationships  int
	Truncated      bool
}

func Run(d model.Document, o Options) (Result, error) {
	if o.MaxPaths < 1 || o.MaxDepth < 1 {
		return Result{}, fmt.Errorf("invalid analysis bounds")
	}

	assets := make(map[string]model.Asset, len(d.Assets))
	labels := make(map[string]string, len(d.Assets)+len(d.Identities))
	for _, asset := range d.Assets {
		assets[asset.ID] = asset
		labels[asset.ID] = asset.Name
	}
	for _, identity := range d.Identities {
		labels[identity.ID] = identity.Name
	}

	adj := make(map[string][]model.Relationship)
	for _, relationship := range d.Relationships {
		// Structural inventory links describe containment/observation, not an access transition.
		// They remain in the graph but must never become candidate attack-path edges.
		if relationship.Structural || !relationship.PathEligible {
			continue
		}
		adj[relationship.From] = append(adj[relationship.From], relationship)
	}
	for id := range adj {
		sort.Slice(adj[id], func(i, j int) bool {
			if adj[id][i].To == adj[id][j].To {
				return adj[id][i].Kind < adj[id][j].Kind
			}
			return adj[id][i].To < adj[id][j].To
		})
	}

	result := Result{
		Engagement:     d.Engagement.Name,
		Paths:          make([]Path, 0),
		AlreadyReached: make([]string, 0),
		Unreachable:    make([]string, 0),
		NodeLabels:     labels,
		Nodes:          len(labels),
		Relationships:  len(d.Relationships),
	}

	for _, objective := range d.Objectives {
		objectivePaths := 0
		found := false
		alreadyReached := false
		overflow := false

		for _, entry := range d.EntryPoints {
			if entry == objective {
				alreadyReached = true
				continue
			}
			if overflow {
				break
			}
			visited := map[string]bool{entry: true}
			var walk func(string, []string, []Step)

			walk = func(current string, nodes []string, steps []Step) {
				if overflow {
					return
				}
				if current == objective {
					found = true
					if objectivePaths >= o.MaxPaths {
						result.Truncated = true
						overflow = true
						return
					}

					confidence := pathConfidence(steps)
					criticality := 1
					if asset, ok := assets[objective]; ok {
						criticality = asset.Criticality
					}
					score := int(math.Round(float64(criticality*20*confidence) / 100))
					result.Paths = append(result.Paths, Path{
						EntryPoint: entry,
						Objective:  objective,
						Nodes:      append([]string(nil), nodes...),
						Steps:      append([]Step(nil), steps...),
						Score:      score,
						Confidence: confidence,
					})
					objectivePaths++
					return
				}

				if len(steps) >= o.MaxDepth {
					for _, edge := range adj[current] {
						if !visited[edge.To] {
							result.Truncated = true
							break
						}
					}
					return
				}

				for _, edge := range adj[current] {
					if visited[edge.To] {
						continue
					}
					visited[edge.To] = true
					step := Step{
						From:       edge.From,
						To:         edge.To,
						Kind:       edge.Kind,
						Confidence: edge.Confidence,
						Evidence:   append([]string(nil), edge.Evidence...),
						Notes:      edge.Notes,
					}
					walk(edge.To, append(nodes, edge.To), append(steps, step))
					delete(visited, edge.To)
					if overflow {
						return
					}
				}
			}

			walk(entry, []string{entry}, nil)
		}

		if alreadyReached {
			result.AlreadyReached = append(result.AlreadyReached, objective)
		}
		if !found && !alreadyReached {
			result.Unreachable = append(result.Unreachable, objective)
		}
	}

	sort.SliceStable(result.Paths, func(i, j int) bool {
		if result.Paths[i].Score != result.Paths[j].Score {
			return result.Paths[i].Score > result.Paths[j].Score
		}
		if result.Paths[i].Confidence != result.Paths[j].Confidence {
			return result.Paths[i].Confidence > result.Paths[j].Confidence
		}
		return len(result.Paths[i].Steps) < len(result.Paths[j].Steps)
	})

	return result, nil
}

func pathConfidence(steps []Step) int {
	confidence := 1.0
	for _, step := range steps {
		confidence *= float64(step.Confidence) / 100
	}
	return int(math.Round(confidence * 100))
}
