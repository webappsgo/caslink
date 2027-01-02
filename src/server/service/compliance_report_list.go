package service

import (
	"context"
	"encoding/json"
	"time"

	"github.com/webappsgo/caslink/src/server/store"
)

func (s *ComplianceReportService) List(ctx context.Context) ([]ComplianceReport, error) {
	reports := []ComplianceReport{}
	queryCtx, cancelQuery := context.WithTimeout(ctx, 2*time.Minute)
	defer cancelQuery()
	err := s.store.ReadServer(ctx, func(q store.ReadQuerier) error {
		rows, err := q.QueryContext(queryCtx, `SELECT id,status,snapshot,created_at FROM compliance_reports ORDER BY created_at DESC,id`)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var report ComplianceReport
			var snapshot, created string
			if err := rows.Scan(&report.ID, &report.Status, &snapshot, &created); err != nil {
				return err
			}
			report.Snapshot = json.RawMessage(snapshot)
			report.CreatedAt, err = time.Parse(time.RFC3339Nano, created)
			if err != nil {
				return err
			}
			reports = append(reports, report)
		}
		return rows.Err()
	})
	return reports, err
}
