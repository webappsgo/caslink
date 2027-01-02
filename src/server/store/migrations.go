package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
)

type migrationStep struct {
	version string
	apply   func(context.Context, *Store) error
}

var migrationSteps = []migrationStep{}

func runMigrationSteps(
	ctx context.Context,
	current string,
	steps []migrationStep,
	apply func(context.Context, migrationStep) error,
	record func(context.Context, string) error,
) error {
	if len(steps) == 0 {
		return nil
	}
	if apply == nil || record == nil {
		return errors.New("migration callbacks are required when steps are present")
	}
	current = strings.TrimSpace(current)
	if current != "" && !validMigrationVersion(current) {
		return fmt.Errorf("current migration version %q must contain 12 digits", current)
	}
	previousStep := ""
	for _, step := range steps {
		if !validMigrationVersion(step.version) {
			return fmt.Errorf("migration version %q must contain 12 digits", step.version)
		}
		if previousStep != "" && step.version <= previousStep {
			return fmt.Errorf("migration versions must be strictly increasing: %s follows %s", step.version, previousStep)
		}
		if step.apply == nil {
			return fmt.Errorf("migration %s has no operation", step.version)
		}
		if current == "" || step.version > current {
			if err := apply(ctx, step); err != nil {
				return fmt.Errorf("apply migration %s: %w", step.version, err)
			}
			if err := record(ctx, step.version); err != nil {
				return fmt.Errorf("record migration %s: %w", step.version, err)
			}
			current = step.version
		}
		previousStep = step.version
	}
	return nil
}

func (s *Store) runMigrations() error {
	if len(migrationSteps) == 0 {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), queryTimeout)
	defer cancel()
	var current string
	err := s.ServerDB.QueryRowContext(ctx, `SELECT value FROM server_state WHERE key='server.spec_version'`).Scan(&current)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("read server spec version: %w", err)
	}
	return runMigrationSteps(ctx, strings.TrimSpace(current), migrationSteps, func(ctx context.Context, step migrationStep) error {
		return step.apply(ctx, s)
	}, s.recordMigrationVersion)
}

func (s *Store) recordMigrationVersion(ctx context.Context, version string) error {
	if !validMigrationVersion(version) {
		return errors.New("migration version must contain 12 digits")
	}
	return s.WriteServer(ctx, func(tx *sql.Tx) error {
		result, err := tx.ExecContext(ctx, `UPDATE server_state SET value=?, updated_at=? WHERE key='server.spec_version'`, version, time.Now().UTC().Format(time.RFC3339Nano))
		if err != nil {
			return fmt.Errorf("write migration version: %w", err)
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return fmt.Errorf("confirm migration version write: %w", err)
		}
		if updated != 1 {
			return errors.New("server specification version record is missing")
		}
		return nil
	})
}

func validMigrationVersion(version string) bool {
	if len(version) != 12 {
		return false
	}
	for _, digit := range version {
		if digit < '0' || digit > '9' {
			return false
		}
	}
	return true
}
