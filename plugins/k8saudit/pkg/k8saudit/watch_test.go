// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2026 The Falco Authors.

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

package k8saudit

import (
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk/plugins/source"
)

const testAuditEvent = `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata","auditID":"test","stage":"ResponseComplete","requestURI":"/api","verb":"get","user":{"username":"test"},"sourceIPs":["127.0.0.1"],"objectRef":{"resource":"pods","namespace":"default","name":"test"},"responseStatus":{"metadata":{},"code":200},"requestReceivedTimestamp":"2023-01-01T00:00:00.000000Z","stageTimestamp":"2023-01-01T00:00:01.000000Z"}`

// safeBuffer is a thread-safe buffer for capturing log output in tests.
type safeBuffer struct {
	mu  sync.Mutex
	buf []byte
}

func (b *safeBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.buf = append(b.buf, p...)
	return len(p), nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func newTestPlugin() (*Plugin, *safeBuffer) {
	p := &Plugin{}
	p.Config.Reset()
	buf := &safeBuffer{}
	p.logger = log.New(buf, "", 0)
	return p, buf
}

func TestOpenFileWatch_DetectsNewContent(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	// Write an invalid line; if the watcher reads the appended content,
	// parseAuditEventsAndPush logs a parse error proving the content was read.
	f.WriteString("SENTINEL\n")
	f.Close()

	time.Sleep(200 * time.Millisecond)

	if logBuf.String() == "" {
		t.Error("watcher did not process appended file content")
	}
}

func TestOpenFileWatch_HandlesRotation(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte(testAuditEvent+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// Simulate rotation: remove and recreate
	os.Remove(filePath)
	if err := os.WriteFile(filePath, []byte("SENTINEL\n"), 0644); err != nil {
		t.Fatal(err)
	}

	time.Sleep(200 * time.Millisecond)

	if logBuf.String() == "" {
		t.Error("watcher did not process rotated file content")
	}
}

func TestOpenFileWatch_HandlesTruncation(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	// Write two events so the initial offset is large
	if err := os.WriteFile(filePath, []byte(testAuditEvent+"\n"+testAuditEvent+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// Truncate and rewrite with less data (simulates logrotate copytruncate).
	// Without truncation detection the watcher would seek past EOF and miss this.
	if err := os.WriteFile(filePath, []byte("SENTINEL\n"), 0644); err != nil {
		t.Fatal(err)
	}

	time.Sleep(200 * time.Millisecond)

	if logBuf.String() == "" {
		t.Error("watcher did not detect file truncation")
	}
}

func TestOpenFileWatch_NoTrailingNewline(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// First append: incomplete line without a trailing newline must be left
	// unread until the newline arrives.
	f, err := os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("XMARKER")
	f.Close()

	time.Sleep(200 * time.Millisecond)

	if logged := logBuf.String(); logged != "" {
		t.Fatalf("watcher parsed an incomplete line before newline arrived, log: %s", logged)
	}

	// Second append completes the line; the combined line must be parsed once.
	f, err = os.OpenFile(filePath, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString("YSECOND\n")
	f.Close()

	time.Sleep(200 * time.Millisecond)

	logged := logBuf.String()
	if !strings.Contains(logged, "XMARKERYSECOND") {
		t.Fatalf("watcher did not reassemble split line, log: %s", logged)
	}
	if lines := strings.Split(strings.TrimSpace(logged), "\n"); len(lines) != 1 {
		t.Errorf("expected 1 parse error for combined line, got %d:\n%s", len(lines), logged)
	}
}

func testEventWithID(auditID string) string {
	return strings.Replace(testAuditEvent, `"auditID":"test"`, `"auditID":"`+auditID+`"`, 1)
}

func appendBytes(t *testing.T, path string, data []byte) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0644)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.Write(data); err != nil {
		t.Fatal(err)
	}
}

func waitForEvents(t *testing.T, inst source.Instance, want int, timeout time.Duration) []string {
	t.Helper()
	evts := &bufferEventWriters{}
	var got []string
	deadline := time.Now().Add(timeout)
	for len(got) < want && time.Now().Before(deadline) {
		n, err := inst.NextBatch(nil, evts)
		if err != nil && !errors.Is(err, sdk.ErrTimeout) {
			t.Fatalf("NextBatch error after %d events: %v", len(got), err)
		}
		if n > 0 {
			got = append(got, evts.buf.String())
		}
	}
	if len(got) < want {
		t.Fatalf("received %d events within %s, want %d", len(got), timeout, want)
	}
	return got
}

func expectNoEvents(t *testing.T, inst source.Instance, duration time.Duration) {
	t.Helper()
	evts := &bufferEventWriters{}
	deadline := time.Now().Add(duration)
	for time.Now().Before(deadline) {
		n, err := inst.NextBatch(nil, evts)
		if err != nil && !errors.Is(err, sdk.ErrTimeout) {
			t.Fatalf("NextBatch error: %v", err)
		}
		if n > 0 {
			t.Fatalf("received unexpected event: %s", evts.buf.String())
		}
	}
}

func TestOpenFileWatch_PartialLineAcrossWrites(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// Split in two writes with a pause between.
	ev1 := []byte(testEventWithID("split-two") + "\n")
	appendBytes(t, filePath, ev1[:len(ev1)/2])
	expectNoEvents(t, inst, 100*time.Millisecond)
	appendBytes(t, filePath, ev1[len(ev1)/2:])

	// Split inside a 4-byte UTF-8 sequence across three writes.
	ev2 := []byte(testEventWithID("utf8-🔥-end") + "\n")
	emojiPos := strings.Index(string(ev2), "🔥")
	appendBytes(t, filePath, ev2[:emojiPos+1])
	time.Sleep(30 * time.Millisecond)
	appendBytes(t, filePath, ev2[emojiPos+1:emojiPos+3])
	time.Sleep(30 * time.Millisecond)
	appendBytes(t, filePath, ev2[emojiPos+3:])

	// CRLF split between \r and \n.
	ev3 := []byte(testEventWithID("crlf-split") + "\r\n")
	appendBytes(t, filePath, ev3[:len(ev3)-1])
	time.Sleep(30 * time.Millisecond)
	appendBytes(t, filePath, ev3[len(ev3)-1:])

	// Multiple complete lines plus trailing partial in one write: complete lines
	// must arrive before the trailing partial is finished.
	gotInitial := waitForEvents(t, inst, 3, 3*time.Second)
	for i, want := range []string{"split-two", "utf8-🔥-end", "crlf-split"} {
		if id := auditIDOf(t, []byte(gotInitial[i])); id != want {
			t.Errorf("event %d: auditID %q, want %q", i, id, want)
		}
	}

	ev4 := testEventWithID("multi-1") + "\n"
	ev5 := testEventWithID("multi-2") + "\n"
	ev6 := testEventWithID("multi-3") + "\n"
	cut := len(ev6) / 2
	appendBytes(t, filePath, []byte(ev4+ev5+ev6[:cut]))

	gotWhole := waitForEvents(t, inst, 2, 3*time.Second)
	for i, want := range []string{"multi-1", "multi-2"} {
		if id := auditIDOf(t, []byte(gotWhole[i])); id != want {
			t.Errorf("multi whole event %d: auditID %q, want %q", i, id, want)
		}
	}
	expectNoEvents(t, inst, 100*time.Millisecond)

	appendBytes(t, filePath, []byte(ev6[cut:]))
	gotTail := waitForEvents(t, inst, 1, 3*time.Second)
	if id := auditIDOf(t, []byte(gotTail[0])); id != "multi-3" {
		t.Errorf("multi tail event: auditID %q, want multi-3", id)
	}
	expectNoEvents(t, inst, 150*time.Millisecond)

	if logged := logBuf.String(); logged != "" {
		t.Errorf("unexpected errors logged:\n%s", logged)
	}
}

func TestOpenFileWatch_OversizedHalfLineSkipsToNextNewline(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	p.Config.MaxEventSize = 1024
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// Write a half-line exceeding MaxEventSize across multiple chunks with no newline.
	appendBytes(t, filePath, []byte(strings.Repeat("x", 600)))
	time.Sleep(50 * time.Millisecond)
	appendBytes(t, filePath, []byte(strings.Repeat("y", 600)))
	time.Sleep(100 * time.Millisecond)
	appendBytes(t, filePath, []byte(strings.Repeat("z", 600)))
	time.Sleep(100 * time.Millisecond)

	// Complete the oversized line and follow immediately with a valid event.
	appendBytes(t, filePath, []byte("end\n"+testEventWithID("after-oversized")+"\n"))

	got := waitForEvents(t, inst, 1, 3*time.Second)
	if id := auditIDOf(t, []byte(got[0])); id != "after-oversized" {
		t.Fatalf("auditID %q, want after-oversized", id)
	}

	lines := strings.Split(strings.TrimSpace(logBuf.String()), "\n")
	if len(lines) != 1 || !strings.Contains(lines[0], "token too long") {
		t.Errorf("expected exactly 1 ErrTooLong log, got %d:\n%s", len(lines), logBuf.String())
	}
}

func TestOpenFileWatch_RotationWithPartialTail(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, logBuf := newTestPlugin()
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	// Write a complete event and a trailing partial line, then rotate (rename + create).
	appendBytes(t, filePath, []byte(testEventWithID("before-rot")+"\n"+testEventWithID("dropped-half")[:80]))
	gotBefore := waitForEvents(t, inst, 1, 2*time.Second)
	if id := auditIDOf(t, []byte(gotBefore[0])); id != "before-rot" {
		t.Fatalf("auditID %q, want before-rot", id)
	}

	if err := os.Rename(filePath, filepath.Join(tmpDir, "audit.log.1")); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filePath, []byte(testEventWithID("after-rot")+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	gotAfter := waitForEvents(t, inst, 1, 2*time.Second)
	if id := auditIDOf(t, []byte(gotAfter[0])); id != "after-rot" {
		t.Fatalf("auditID %q, want after-rot", id)
	}
	expectNoEvents(t, inst, 150*time.Millisecond)
	if logged := logBuf.String(); logged != "" {
		t.Errorf("unexpected errors logged:\n%s", logged)
	}
}

func TestOpenFileWatch_MultipleOversizedLinesInOneWrite(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte{}, 0644); err != nil {
		t.Fatal(err)
	}

	p, _ := newTestPlugin()
	p.Config.MaxEventSize = 1024
	inst, err := p.OpenFileWatch(filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()

	time.Sleep(100 * time.Millisecond)

	batch := fmt.Sprintf("%s\n%s\n%s\n%s\n%s\n",
		testEventWithID("ok-1"),
		strings.Repeat("a", 1500),
		testEventWithID("ok-2"),
		strings.Repeat("b", 1500),
		testEventWithID("ok-3"),
	)
	appendBytes(t, filePath, []byte(batch))

	got := waitForEvents(t, inst, 3, 3*time.Second)
	for i, want := range []string{"ok-1", "ok-2", "ok-3"} {
		if id := auditIDOf(t, []byte(got[i])); id != want {
			t.Errorf("event %d: auditID %q, want %q", i, id, want)
		}
	}
}

func TestOpen_FileScheme(t *testing.T) {
	tmpDir := t.TempDir()
	filePath := filepath.Join(tmpDir, "audit.log")

	if err := os.WriteFile(filePath, []byte(testAuditEvent+"\n"), 0644); err != nil {
		t.Fatal(err)
	}

	p, _ := newTestPlugin()
	inst, err := p.Open("file://" + filePath)
	if err != nil {
		t.Fatal(err)
	}
	defer inst.(sdk.Closer).Close()
}
