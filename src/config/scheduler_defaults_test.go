package config

import (
	"regexp"
	"testing"
)

func TestRandomizedSchedulerScheduleStaysInConfiguredWindow(t *testing.T) {
	weekdayPattern := regexp.MustCompile(`^[0-5]?[0-9] [3-5] \* \* \*$`)
	sundayPattern := regexp.MustCompile(`^[0-5]?[0-9] [3-5] \* \* 0$`)
	for _, taskID := range randomizedSchedulerTaskIDs {
		schedule := randomizedSchedulerSchedule(taskID)
		pattern := weekdayPattern
		if taskID == "geoip_update" {
			pattern = sundayPattern
		}
		if !pattern.MatchString(schedule) {
			t.Errorf("randomizedSchedulerSchedule(%q) = %q, outside its required window", taskID, schedule)
		}
		if again := randomizedSchedulerSchedule(taskID); again != schedule {
			t.Errorf("randomizedSchedulerSchedule(%q) changed within the same process: %q then %q", taskID, schedule, again)
		}
	}
}
