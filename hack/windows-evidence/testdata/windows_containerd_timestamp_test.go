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

package filelog

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"k8s.io/node-problem-detector/pkg/systemlogmonitor/logwatchers/types"
)

// The timestamp includes a zone. Parsing it must preserve the instant, even if
// the node's local time differs from UTC. Do not run this test in parallel.
func TestWindowsContainerdTimestamp(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "config", "windows-containerd-monitor-filelog.json"))
	require.NoError(t, err)
	var cfg types.WatcherConfig
	require.NoError(t, json.Unmarshal(data, &cfg))
	tr := newTranslatorOrDie(cfg.PluginConfig)
	saved := time.Local
	time.Local = time.FixedZone("UTC+09", 9*60*60)
	t.Cleanup(func() { time.Local = saved })

	want := time.Date(2026, 12, 16, 12, 0, 0, 123000000, time.UTC)
	for _, timestamp := range []string{"2026-12-16T12:00:00.123Z", "2026-12-16T13:00:00.123+01:00"} {
		t.Run(timestamp, func(t *testing.T) {
			got, err := tr.translate(`time="` + timestamp + `" level=error msg="sample"`)
			require.NoError(t, err)
			require.Equal(t, want, got.Timestamp.UTC())
		})
	}
}
