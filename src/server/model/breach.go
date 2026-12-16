package model

// BreachStatus is the canonical lifecycle state for compliance breach records.
type BreachStatus string

const (
	BreachDetected      BreachStatus = "detected"
	BreachInvestigating BreachStatus = "investigating"
	BreachContained     BreachStatus = "contained"
	BreachNotifying     BreachStatus = "notifying"
	BreachRemediated    BreachStatus = "remediated"
	BreachResolved      BreachStatus = "resolved"
)
