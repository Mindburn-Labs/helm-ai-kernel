// Package disclosure selects a public computation before reading its private input.
package disclosure

import "errors"

const (
	CatalogID     = "helm.disclosure.catalog.v1"
	TaskID        = "total_units_reaches_threshold.v1"
	ComputationID = "threshold_sentence.v1"
)

var errUnproved = errors.New("no unique approved least disclosure for this task")

// A partition lists the observable class of each possible (reached, odd)
// pair, in this order: (false,false), (false,true), (true,false), (true,true).
type partition [4]uint8

type computation struct {
	id   string
	view partition
}

// A receiver can recover a from b exactly when inputs indistinguishable by b
// are also indistinguishable by a. Class numbers have no significance.
func factorsThrough(a, b partition) bool {
	for i, class := range b {
		for j, other := range b {
			if class == other && a[i] != a[j] {
				return false
			}
		}
	}
	return true
}

func least(answer partition, catalog []computation) (string, error) {
	var sufficient []computation
	for _, c := range catalog {
		if factorsThrough(answer, c.view) {
			sufficient = append(sufficient, c)
		}
	}
	var chosen string
	for _, c := range sufficient {
		least := true
		for _, other := range sufficient {
			if !factorsThrough(c.view, other.view) {
				least = false
				break
			}
		}
		if least {
			if chosen != "" {
				return "", errUnproved
			}
			chosen = c.id
		}
	}
	if chosen == "" {
		return "", errUnproved
	}
	return chosen, nil
}

// Plan binds the public threshold to a computation selected from the closed catalog.
// A zero Plan has no computation and cannot evaluate private data.
type Plan struct {
	threshold   int64
	computation string
}

func (p Plan) ComputationID() string { return p.computation }

// Select considers only public mandate fields. Every allowed threshold admits
// both answers and both parities within the supported totals format.
func Select(catalogID, taskID string, threshold int64) (Plan, error) {
	if catalogID != CatalogID || taskID != TaskID || threshold < -999998 || threshold > 999998 {
		return Plan{}, errUnproved
	}
	answer := partition{0, 0, 1, 1}
	catalog := []computation{
		{"silence.v1", partition{0, 0, 0, 0}},
		{"total_parity.v1", partition{0, 1, 0, 1}},
		{ComputationID, partition{0, 0, 1, 1}},
		{"threshold_and_parity.v1", partition{0, 1, 2, 3}},
	}
	id, err := least(answer, catalog)
	if err != nil || id != ComputationID {
		return Plan{}, errUnproved
	}
	return Plan{threshold: threshold, computation: id}, nil
}
