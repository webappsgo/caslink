package metrics

import (
	"math"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/shirou/gopsutil/v3/cpu"
	"github.com/shirou/gopsutil/v3/mem"
)

// systemCollector exposes host CPU and memory usage when
// server.metrics.include_system is enabled. It samples on scrape so it does
// not create a process-wide goroutine or require separate lifecycle hooks.
type systemCollector struct {
	cpuUsage    *prometheus.Desc
	memoryUsage *prometheus.Desc
	memoryUsed  *prometheus.Desc
	memoryTotal *prometheus.Desc
}

func newSystemCollector() *systemCollector {
	return &systemCollector{
		cpuUsage: prometheus.NewDesc(
			"caslink_system_cpu_usage_percent", "Current host CPU usage percentage.", nil, nil),
		memoryUsage: prometheus.NewDesc(
			"caslink_system_memory_usage_percent", "Current host memory usage percentage.", nil, nil),
		memoryUsed: prometheus.NewDesc(
			"caslink_system_memory_used_bytes", "Host memory used in bytes.", nil, nil),
		memoryTotal: prometheus.NewDesc(
			"caslink_system_memory_total_bytes", "Total host memory in bytes.", nil, nil),
	}
}

// Describe implements prometheus.Collector.
func (c *systemCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.cpuUsage
	ch <- c.memoryUsage
	ch <- c.memoryUsed
	ch <- c.memoryTotal
}

// Collect implements prometheus.Collector.
func (c *systemCollector) Collect(ch chan<- prometheus.Metric) {
	if percent, err := cpu.Percent(0, false); err == nil && len(percent) > 0 && finitePercent(percent[0]) {
		ch <- prometheus.MustNewConstMetric(c.cpuUsage, prometheus.GaugeValue, percent[0])
	}
	usage, err := mem.VirtualMemory()
	if err != nil || usage.Total == 0 || !finitePercent(usage.UsedPercent) || usage.Used > usage.Total {
		return
	}
	ch <- prometheus.MustNewConstMetric(c.memoryUsage, prometheus.GaugeValue, usage.UsedPercent)
	ch <- prometheus.MustNewConstMetric(c.memoryUsed, prometheus.GaugeValue, float64(usage.Used))
	ch <- prometheus.MustNewConstMetric(c.memoryTotal, prometheus.GaugeValue, float64(usage.Total))
}

func finitePercent(value float64) bool {
	return !math.IsNaN(value) && !math.IsInf(value, 0) && value >= 0 && value <= 100
}
