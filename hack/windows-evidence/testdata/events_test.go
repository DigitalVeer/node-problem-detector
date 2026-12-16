/*
Copyright 2026 The Kubernetes Authors.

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

package verification

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	v1 "k8s.io/api/core/v1"
	"k8s.io/client-go/kubernetes/scheme"
)

// newEventServer handles the Node requests made by the Kubernetes exporter
// and exposes the Events it receives to the test.
func newEventServer(t *testing.T) (*httptest.Server, <-chan *v1.Event) {
	t.Helper()
	events := make(chan *v1.Event, 1)
	mux := http.NewServeMux()
	serveNode := func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"kind":"Node","apiVersion":"v1","metadata":{"name":"test-node","uid":"test-uid"}}`)
	}
	mux.HandleFunc("GET /api/v1/nodes/test-node", serveNode)
	mux.HandleFunc("PATCH /api/v1/nodes/test-node/status", serveNode)
	mux.HandleFunc("POST /api/v1/namespaces/npd-test/events", func(w http.ResponseWriter, r *http.Request) {
		data, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read Event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		// NPD sends Kubernetes protobuf by default.
		event := &v1.Event{}
		if _, _, err := scheme.Codecs.UniversalDeserializer().Decode(data, nil, event); err != nil {
			t.Errorf("decode Event: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", r.Header.Get("Content-Type"))
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write(data)
		select {
		case events <- event:
		case <-t.Context().Done():
		}
	})
	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)
	return server, events
}

// Launch a new NPD process per case. Only the runner changes time zones.
// A negative outcome requires the watcher's explicit reason, never silence alone.
func TestContainerdEvents(t *testing.T) {
	zone, seconds := time.Now().Zone()
	require.Equal(t, os.Getenv("EXPECTED_OFFSET"), fmt.Sprint(seconds))
	t.Logf("Windows local time zone: %s offset_seconds=%d", zone, seconds)
	one := time.FixedZone("offset", 3600)
	for _, c := range []struct {
		name      string
		age       time.Duration
		loc       *time.Location
		broken    string
		corrected string
	}{
		{"recent-Z", 30 * time.Second, time.UTC, map[int]string{0: "event", 32400: "discard", -18000: "event"}[seconds], "event"},
		{"stale-Z", 10 * time.Minute, time.UTC, map[int]string{0: "discard", 32400: "discard", -18000: "event"}[seconds], "discard"},
		{"recent-offset", 30 * time.Second, one, "parse-error", "event"},
	} {
		for _, corrected := range []bool{false, true} {
			layout, want := "shipped", c.broken
			if corrected {
				layout, want = "RFC3339Nano", c.corrected
			}
			t.Run(c.name+"-"+layout, func(t *testing.T) {
				dir := t.TempDir()
				data, err := os.ReadFile(os.Getenv("WINDOWS_LOG_CONFIG"))
				require.NoError(t, err)
				if corrected {
					old := []byte("2006-01-02T15:04:05.999999999Z")
					require.Equal(t, 1, bytes.Count(data, old))
					data = bytes.Replace(data, old, []byte(time.RFC3339Nano), 1)
				}
				var cfg map[string]json.RawMessage
				require.NoError(t, json.Unmarshal(data, &cfg))
				cfg["logPath"] = json.RawMessage(`"containerd.log"`)
				data, err = json.Marshal(cfg)
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "monitor.json"), data, 0600))
				server, events := newEventServer(t)
				ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
				defer cancel()
				cmd := exec.CommandContext(ctx, os.Getenv("NPD_BINARY"),
					"--config.system-log-monitor=monitor.json", "--hostname-override=test-node", "--event-namespace=npd-test",
					"--apiserver-override="+server.URL+"?inClusterConfig=false", "--port=0", "--prometheus-port=0", "--v=5")
				cmd.Dir = dir
				const msg = "failed to pull and unpack image. failed to extract layer. archive/tar: invalid tar header"
				stamp := time.Now().Add(-c.age).In(c.loc).Format(time.RFC3339Nano)
				line := fmt.Sprintf("time=%q level=error msg=%q\r\n", stamp, msg)
				require.NoError(t, os.WriteFile(filepath.Join(dir, "containerd.log"), []byte(line), 0600))
				var logs bytes.Buffer
				cmd.Stdout = &logs
				cmd.Stderr = &logs
				require.NoError(t, cmd.Start())
				done := make(chan error, 1)
				go func() { done <- cmd.Wait() }()
				wait := 4 * time.Second
				if want == "event" {
					wait = 12 * time.Second
				}
				var event *v1.Event
				select {
				case err := <-done:
					t.Fatalf("early exit %v: %s", err, &logs)
				case event = <-events:
				case <-time.After(wait):
				}
				cancel()
				<-done
				got := "no-evidence"
				if event != nil {
					require.Equal(t, v1.EventTypeWarning, event.Type)
					require.Equal(t, "CorruptContainerImageLayer", event.Reason)
					require.Equal(t, "containerd", event.Source.Component)
					require.Contains(t, event.Message, msg)
					require.Equal(t, "Node", event.InvolvedObject.Kind)
					require.Equal(t, "test-node", event.InvolvedObject.Name)
					require.Equal(t, "test-uid", string(event.InvolvedObject.UID))
					t.Logf("POST Warning %s source=%s Node/%s uid=%s message=%q", event.Reason, event.Source.Component, event.InvolvedObject.Name, event.InvolvedObject.UID, event.Message)
					got = "event"
				} else {
					for _, line := range strings.Split(logs.String(), "\n") {
						if !strings.Contains(line, msg) {
							continue
						}
						if strings.Contains(line, "Throwing away msg") && strings.Contains(line, "before start time") {
							got = "discard"
							t.Log(line)
						}
						if strings.Contains(line, "Unable to parse line") && strings.Contains(line, "timestamp") {
							got = "parse-error"
							t.Log(line)
						}
					}
				}
				t.Logf("RESULT offset=%d case=%s layout=%s time=%s outcome=%s", seconds, c.name, layout, stamp, got)
				require.Equal(t, want, got, logs.String())
			})
		}
	}
}
