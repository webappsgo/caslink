package config

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"sync"
)

var randomizedSchedulerTaskIDs = []string{"geoip_update", "blocklist_update", "cve_update", "update_check"}

var randomizedSchedulerDefaultsOnce sync.Once
var randomizedSchedulerDefaults map[string]string

func randomizedSchedulerSchedule(taskID string) string {
	randomizedSchedulerDefaultsOnce.Do(func() {
		randomizedSchedulerDefaults = make(map[string]string, len(randomizedSchedulerTaskIDs))
		for _, id := range randomizedSchedulerTaskIDs {
			window, err := rand.Int(rand.Reader, big.NewInt(180))
			if err != nil {
				window = big.NewInt(0)
			}
			minuteOfWindow := int(window.Int64())
			schedule := fmt.Sprintf("%d %d * * *", minuteOfWindow%60, 3+minuteOfWindow/60)
			if id == "geoip_update" {
				schedule = fmt.Sprintf("%d %d * * 0", minuteOfWindow%60, 3+minuteOfWindow/60)
			}
			randomizedSchedulerDefaults[id] = schedule
		}
	})
	if schedule, exists := randomizedSchedulerDefaults[taskID]; exists {
		return schedule
	}
	return "0 3 * * *"
}
