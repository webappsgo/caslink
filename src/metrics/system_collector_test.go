package metrics

import (
	"math"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

func TestSystemCollectorExposesCPUAndHostMemory(t *testing.T) {
	registry := prometheus.NewRegistry()
	if err := registry.Register(newSystemCollector()); err != nil {
		t.Fatalf("register system collector: %v", err)
	}
	families, err := registry.Gather()
	if err != nil {
		t.Fatalf("gather system metrics: %v", err)
	}
	found := make(map[string]bool, len(families))
	for _, family := range families {
		found[family.GetName()] = true
	}
	for _, name := range []string{
		"caslink_system_cpu_usage_percent",
		"caslink_system_memory_usage_percent",
		"caslink_system_memory_used_bytes",
		"caslink_system_memory_total_bytes",
	} {
		if !found[name] {
			t.Errorf("system collector omitted %s", name)
		}
	}
}

func TestFinitePercentRejectsInvalidValues(t *testing.T) {
	for _, value := range []float64{0, 1, 50, 100} {
		if !finitePercent(value) {
			t.Errorf("finitePercent(%v) = false, want true", value)
		}
	}
	for _, value := range []float64{-1, 101, math.NaN(), math.Inf(1), math.Inf(-1)} {
		if finitePercent(value) {
			t.Errorf("finitePercent(%v) = true, want false", value)
		}
	}
}
