package service

import "time"

type ComplianceReportSnapshot struct {
	ID          string              `json:"id"`
	GeneratedAt time.Time           `json:"generated_at"`
	Standards   []string            `json:"standards"`
	Scores      map[string]*int     `json:"scores"`
	Findings    []ComplianceFinding `json:"findings"`
}
