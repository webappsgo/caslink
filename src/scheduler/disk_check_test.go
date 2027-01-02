package scheduler

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/webappsgo/caslink/src/config"
)

func TestDiskCheckDeduplicatesVolumeAndRecovers(t *testing.T) {
	s := newTestScheduler(t)
	s.dataDir, s.logDir, s.backupDir = "data", "logs", "backup"
	s.diskVolumeID = func(string) (string, error) { return "volume-a", nil }
	free := uint64(10)
	s.diskCapacity = func(string) (uint64, uint64, error) { return 100, free, nil }
	s.SetDiskLowConfig(config.DiskLowNotifyConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"})
	var sent []string
	s.SetDiskLowEmailSender(func(_ context.Context, path string, used float64, available uint64, threshold int) error {
		sent = append(sent, fmt.Sprintf("%s:%.0f:%d:%d", path, used, available, threshold))
		return nil
	})

	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 1 || sent[0] != "data:90:10:85" {
		t.Fatalf("notifications after repeated high readings = %v, want one for first path on the volume", sent)
	}

	free = 25
	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatal(err)
	}
	free = 10
	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(sent) != 2 {
		t.Fatalf("notifications after recovery and threshold crossing = %v, want two", sent)
	}
}

func TestDiskCheckRetriesFailedEmailUntilDelivery(t *testing.T) {
	s := newTestScheduler(t)
	s.dataDir = "data"
	s.diskVolumeID = func(string) (string, error) { return "volume-a", nil }
	s.diskCapacity = func(string) (uint64, uint64, error) { return 100, 10, nil }
	s.SetDiskLowConfig(config.DiskLowNotifyConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"})
	attempts := 0
	s.SetDiskLowEmailSender(func(context.Context, string, float64, uint64, int) error {
		attempts++
		if attempts == 1 {
			return errors.New("temporary email failure")
		}
		return nil
	})

	for range 3 {
		if err := s.checkDiskSpace(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if attempts != 2 {
		t.Fatalf("email attempts = %d; want one retry after failure and then 24-hour suppression", attempts)
	}
}

func TestDiskCheckBoundsEmailSendBelowTaskDeadline(t *testing.T) {
	s := newTestScheduler(t)
	s.dataDir = "data"
	s.diskVolumeID = func(string) (string, error) { return "volume-a", nil }
	s.diskCapacity = func(string) (uint64, uint64, error) { return 100, 10, nil }
	s.SetDiskLowConfig(config.DiskLowNotifyConfig{Enabled: true, ThresholdPercent: 85, Repeat: "24h"})
	s.SetDiskLowEmailSender(func(ctx context.Context, _ string, _ float64, _ uint64, _ int) error {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Fatal("disk-low email context has no deadline")
		}
		remaining := time.Until(deadline)
		if remaining <= 0 || remaining > 5*time.Second {
			t.Fatalf("disk-low email deadline is %s away, want at most 5s", remaining)
		}
		return nil
	})

	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func TestDiskCheckDisabledDoesNotMeasure(t *testing.T) {
	s := newTestScheduler(t)
	s.dataDir = "missing"
	s.diskVolumeID = func(string) (string, error) { return "", fmt.Errorf("unexpected measurement") }
	s.SetDiskLowConfig(config.DiskLowNotifyConfig{Enabled: false, ThresholdPercent: 85, Repeat: "24h"})
	if err := s.checkDiskSpace(context.Background()); err != nil {
		t.Fatalf("disabled disk check: %v", err)
	}
}

func TestDiskCheckTaskIsRegisteredAsLocalEveryFiveMinutes(t *testing.T) {
	s := newTestScheduler(t)
	s.addTasks()
	for _, candidate := range s.tasks {
		if candidate.id == "disk_check" {
			if candidate.taskType != "local" || candidate.schedule != "@every 5m" || !candidate.enabled {
				t.Fatalf("disk_check = type %q schedule %q enabled %v", candidate.taskType, candidate.schedule, candidate.enabled)
			}
			return
		}
	}
	t.Fatal("disk_check task is not registered")
}
