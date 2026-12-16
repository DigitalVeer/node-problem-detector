/*
Copyright 2026 The Kubernetes Authors All rights reserved.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package systemstatsmonitor

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/shirou/gopsutil/v4/mem"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/attribute"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"

	ssmtypes "k8s.io/node-problem-detector/pkg/systemstatsmonitor/types"
	otelutil "k8s.io/node-problem-detector/pkg/util/otel"
)

func TestWindowsMemoryBytesTotal(t *testing.T) {
	otelutil.ResetForTesting()
	t.Cleanup(otelutil.ResetForTesting)
	reader := sdkmetric.NewManualReader()
	require.NoError(t, otelutil.AddMetricReader(reader))
	otelutil.InitializeMeterProvider()

	data, err := os.ReadFile(filepath.Join("..", "..", "config", "windows-system-stats-monitor.json"))
	require.NoError(t, err)
	var cfg ssmtypes.SystemStatsConfig
	require.NoError(t, json.Unmarshal(data, &cfg))
	mc := NewMemoryCollectorOrDie(&cfg.MemoryConfig)
	host, err := mem.VirtualMemory()
	require.NoError(t, err)
	require.Positive(t, host.Total)
	mc.collect()

	var rm metricdata.ResourceMetrics
	require.NoError(t, reader.Collect(context.Background(), &rm))
	values := make(map[string]int64)
	for _, scope := range rm.ScopeMetrics {
		for _, metric := range scope.Metrics {
			if metric.Name != "memory_bytes_used" {
				continue
			}
			gauge, ok := metric.Data.(metricdata.Gauge[int64])
			require.True(t, ok)
			for _, point := range gauge.DataPoints {
				state, ok := point.Attributes.Value(attribute.Key(stateLabel))
				require.True(t, ok)
				values[state.AsString()] = point.Value
			}
		}
	}
	require.Contains(t, values, "free")
	require.Contains(t, values, "used")
	// The two states come from the same sample. Their split can vary
	// between reads, but their sum must equal physical memory in bytes.
	got := values["free"] + values["used"]
	t.Logf("physical=%d free=%d used=%d sum=%d", host.Total, values["free"], values["used"], got)
	require.Equal(t, int64(host.Total), got)
}
