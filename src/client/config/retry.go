package config

import "time"

// RetryPolicy returns the configured API retry count and base delay.
func (c *CLIConfig) RetryPolicy() (int, time.Duration) {
	retries := 3
	delay := time.Second
	if c == nil {
		return retries, delay
	}
	if c.Retry > 0 {
		retries = c.Retry
	}
	if parsed, err := time.ParseDuration(c.RetryDelay); err == nil && parsed >= 0 {
		delay = parsed
	}
	return retries, delay
}
