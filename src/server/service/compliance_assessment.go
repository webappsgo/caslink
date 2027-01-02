package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/webappsgo/caslink/src/config"
	"github.com/webappsgo/caslink/src/server/store"
)

//go:embed compliance_controls.json
var complianceControlFS embed.FS

type complianceControl struct {
	Standard    string `json:"standard"`
	Requirement string `json:"requirement"`
	Kind        string `json:"kind"`
	Detail      string `json:"detail"`
}

type ComplianceFinding struct {
	ID          string `json:"control_id"`
	Status      string `json:"status"`
	Severity    string `json:"severity,omitempty"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

type ComplianceStandardAssessment struct {
	Standard string              `json:"standard"`
	Enabled  bool                `json:"enabled"`
	Score    *int                `json:"score"`
	Pass     int                 `json:"pass"`
	Partial  int                 `json:"partial"`
	Fail     int                 `json:"fail"`
	Controls []ComplianceFinding `json:"controls"`
	Findings []ComplianceFinding `json:"findings"`
}

type ComplianceAssessment struct {
	GeneratedAt time.Time                      `json:"generated_at"`
	Standards   []string                       `json:"standards"`
	Scores      map[string]*int                `json:"scores"`
	Findings    []ComplianceFinding            `json:"findings"`
	Results     []ComplianceStandardAssessment `json:"results,omitempty"`
}

type ComplianceEvidence struct {
	Status      string
	Source      string
	Class       string
	Remediation string
}

type ComplianceReportService struct {
	store *store.Store
}

type ComplianceReport struct {
	ID        string          `json:"id"`
	Status    string          `json:"status"`
	Snapshot  json.RawMessage `json:"snapshot,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
}

var controlIDSeparators = regexp.MustCompile(`[^a-z0-9]+`)

func complianceControls() ([]complianceControl, error) {
	raw, err := complianceControlFS.ReadFile("compliance_controls.json")
	if err != nil {
		return nil, err
	}
	var controls []complianceControl
	if err := json.Unmarshal(raw, &controls); err != nil {
		return nil, fmt.Errorf("decode compliance control inventory: %w", err)
	}
	if len(controls) == 0 {
		return nil, errors.New("compliance control inventory is empty")
	}
	return controls, nil
}

func ComplianceControlID(standard, requirement string) string {
	standard = strings.ToLower(strings.TrimSpace(standard))
	requirement = strings.ToLower(strings.TrimSpace(requirement))
	requirement = controlIDSeparators.ReplaceAllString(requirement, "-")
	return standard + "/" + strings.Trim(requirement, "-")
}

func AssessCompliance(cfg config.ServerConfig, evidence map[string]ComplianceEvidence) (ComplianceAssessment, error) {
	controls, err := complianceControls()
	if err != nil {
		return ComplianceAssessment{}, err
	}
	assessment := ComplianceAssessment{GeneratedAt: time.Now().UTC(), Standards: []string{}, Scores: map[string]*int{}, Findings: []ComplianceFinding{}, Results: []ComplianceStandardAssessment{}}
	standardEnabled := map[string]bool{
		"gdpr": cfg.Server.Compliance.GDPR, "ccpa": cfg.Server.Compliance.CCPA,
		"hipaa": cfg.Server.Compliance.HIPAA, "soc2": cfg.Server.Compliance.SOC2,
		"pci_dss": cfg.Server.Compliance.PCIDSS, "iso27001": cfg.Server.Compliance.ISO27001,
		"fedramp": cfg.Server.Compliance.FedRAMP, "lgpd": cfg.Server.Compliance.LGPD,
		"pipeda": cfg.Server.Compliance.PIPEDA, "appi": cfg.Server.Compliance.APPI,
		"pdpa": cfg.Server.Compliance.PDPA,
	}
	perStandard := map[string][]complianceControl{}
	for _, control := range controls {
		perStandard[control.Standard] = append(perStandard[control.Standard], control)
	}
	for _, standard := range []string{"gdpr", "ccpa", "hipaa", "soc2", "pci_dss", "iso27001", "fedramp", "lgpd", "pipeda", "appi", "pdpa"} {
		enabled := standardEnabled[standard]
		result := ComplianceStandardAssessment{Standard: standard, Enabled: enabled, Controls: []ComplianceFinding{}, Findings: []ComplianceFinding{}}
		if enabled {
			assessment.Standards = append(assessment.Standards, standard)
		}
		for _, control := range perStandard[standard] {
			if control.Kind == "Operator" {
				continue
			}
			id := ComplianceControlID(standard, control.Requirement)
			item := ComplianceFinding{ID: id, Status: "not_assessed"}
			if enabled {
				if check, ok := evidence[id]; ok && (check.Status == "pass" || check.Status == "partial" || check.Status == "fail") {
					item.Status = check.Status
					item.Evidence = complianceEvidenceReference(check)
					item.Remediation = check.Remediation
					switch item.Status {
					case "fail":
						item.Severity = "high"
						result.Fail++
					case "partial":
						item.Severity = "medium"
						result.Partial++
					default:
						result.Pass++
					}
					if item.Status != "pass" {
						result.Findings = append(result.Findings, item)
						assessment.Findings = append(assessment.Findings, item)
					}
				}
			}
			result.Controls = append(result.Controls, item)
		}
		if enabled {
			denominator := result.Pass + result.Partial + result.Fail
			if denominator > 0 {
				numerator := 100 * (2*result.Pass + result.Partial)
				score := int(math.Floor(float64(numerator)/float64(2*denominator) + 0.5))
				result.Score = &score
			}
		}
		assessment.Scores[standard] = result.Score
		assessment.Results = append(assessment.Results, result)
	}
	sort.Slice(assessment.Findings, func(i, j int) bool {
		if assessment.Findings[i].Severity != assessment.Findings[j].Severity {
			return assessment.Findings[i].Severity == "high"
		}
		return assessment.Findings[i].ID < assessment.Findings[j].ID
	})
	return assessment, nil
}

func complianceEvidenceReference(e ComplianceEvidence) string {
	class := e.Class
	if class == "" {
		class = "configured"
	}
	return e.Source + " (" + class + ")"
}

func NewComplianceReportService(st *store.Store) *ComplianceReportService {
	return &ComplianceReportService{store: st}
}

func (s *ComplianceReportService) Create(ctx context.Context, standard string, cfg config.ServerConfig) (string, error) {
	assessment, err := AssessCompliance(cfg, nil)
	if err != nil {
		return "", err
	}
	if standard != "" {
		selected := false
		for _, item := range assessment.Results {
			if item.Standard == standard && item.Enabled {
				selected = true
				assessment.Standards = []string{standard}
				assessment.Findings = item.Findings
				assessment.Scores = map[string]*int{standard: item.Score}
				assessment.Results = []ComplianceStandardAssessment{item}
				break
			}
		}
		if !selected {
			return "", errors.New("unsupported or disabled compliance standard")
		}
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return "", err
	}
	id := "cr_" + hex.EncodeToString(idBytes[:])
	snapshot, err := json.Marshal(ComplianceReportSnapshot{
		ID: id, GeneratedAt: assessment.GeneratedAt, Standards: assessment.Standards,
		Scores: assessment.Scores, Findings: assessment.Findings,
	})
	if err != nil {
		return "", err
	}
	createdAt := assessment.GeneratedAt.Format(time.RFC3339Nano)
	err = s.store.WriteServer(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO compliance_reports(id,status,standard,snapshot,created_at) VALUES(?,'ready',?,?,?)`, id, standard, string(snapshot), createdAt)
		return err
	})
	return id, err
}

func (s *ComplianceReportService) Get(ctx context.Context, id string) (ComplianceReport, error) {
	var report ComplianceReport
	queryCtx, cancelQuery := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelQuery()
	err := s.store.ReadServer(ctx, func(q store.ReadQuerier) error {
		var snapshot string
		var createdAt string
		if err := q.QueryRowContext(queryCtx, `SELECT id,status,snapshot,created_at FROM compliance_reports WHERE id=?`, id).Scan(&report.ID, &report.Status, &snapshot, &createdAt); err != nil {
			return err
		}
		report.Snapshot = json.RawMessage(snapshot)
		var err error
		report.CreatedAt, err = time.Parse(time.RFC3339Nano, createdAt)
		return err
	})
	return report, err
}
