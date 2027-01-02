package store

import (
	"context"
	"errors"
	"testing"
)

func TestRunMigrationStepsFixture(t *testing.T) {
	steps := []migrationStep{
		{version: "202601010000", apply: func(context.Context, *Store) error { return nil }},
		{version: "202602010000", apply: func(context.Context, *Store) error { return nil }},
	}
	var applied, recorded []string
	err := runMigrationSteps(context.Background(), "202512010000", steps, func(_ context.Context, step migrationStep) error {
		applied = append(applied, step.version)
		return nil
	}, func(_ context.Context, version string) error {
		recorded = append(recorded, version)
		return nil
	})
	if err != nil {
		t.Fatalf("run fixture migrations: %v", err)
	}
	if len(applied) != 2 || len(recorded) != 2 || recorded[1] != "202602010000" {
		t.Fatalf("applied=%v recorded=%v", applied, recorded)
	}
}

func TestRunMigrationStepsFailureDoesNotRecordFailedStep(t *testing.T) {
	failure := errors.New("fixture failure")
	steps := []migrationStep{
		{version: "202601010000", apply: func(context.Context, *Store) error { return nil }},
		{version: "202602010000", apply: func(context.Context, *Store) error { return nil }},
	}
	var recorded []string
	err := runMigrationSteps(context.Background(), "202512010000", steps, func(_ context.Context, step migrationStep) error {
		if step.version == "202602010000" {
			return failure
		}
		return nil
	}, func(_ context.Context, version string) error {
		recorded = append(recorded, version)
		return nil
	})
	if !errors.Is(err, failure) || len(recorded) != 1 || recorded[0] != "202601010000" {
		t.Fatalf("error=%v recorded=%v", err, recorded)
	}
}

func TestRunMigrationStepsEmptyIsNoOp(t *testing.T) {
	if err := runMigrationSteps(context.Background(), "", nil, nil, nil); err != nil {
		t.Fatalf("empty migration list: %v", err)
	}
	if len(migrationSteps) != 0 {
		t.Fatalf("shipped migration steps = %d, want none", len(migrationSteps))
	}
}
