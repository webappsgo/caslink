package metrics

import (
	"testing"
)

func TestDiskCapacityReportsContainingFilesystem(t *testing.T) {
	total, free, err := DiskCapacity(t.TempDir())
	if err != nil {
		t.Fatalf("DiskCapacity(temp dir) error = %v", err)
	}
	if total == 0 || free > total {
		t.Fatalf("DiskCapacity() = total %d, free %d; want positive total and free <= total", total, free)
	}
}

func TestDiskCapacityRejectsMissingPath(t *testing.T) {
	_, _, err := DiskCapacity(t.TempDir() + "/missing")
	if err == nil {
		t.Fatal("DiskCapacity(missing path) error = nil, want error")
	}
}
