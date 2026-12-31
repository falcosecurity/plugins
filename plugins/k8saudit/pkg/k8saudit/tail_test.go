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
	"bytes"
	"errors"
	"io"
	"log"
	"os"
	"slices"
	"strings"
	"testing"
)

// fakeFile is a file in memory. beforeRead, if set, runs before each read and
// can change the content or fail the read.
type fakeFile struct {
	content    string
	beforeRead func() error
}

type fakeFileInfo struct {
	os.FileInfo
	size int64
}

func (i fakeFileInfo) Size() int64 { return i.size }

func (f *fakeFile) Stat() (os.FileInfo, error) {
	return fakeFileInfo{size: int64(len(f.content))}, nil
}

func (f *fakeFile) ReadAt(p []byte, off int64) (int, error) {
	if f.beforeRead != nil {
		if err := f.beforeRead(); err != nil {
			return 0, err
		}
	}
	if off >= int64(len(f.content)) {
		return 0, io.EOF
	}
	n := copy(p, f.content[off:])
	if n < len(p) {
		return n, io.EOF
	}
	return n, nil
}

func newTestTail(f *fakeFile, maxLineSize int) (*lineTail, *bytes.Buffer) {
	logged := &bytes.Buffer{}
	return newLineTail(f, 0, maxLineSize, log.New(logged, "", 0)), logged
}

func expectLines(t *testing.T, tail *lineTail, want ...string) {
	t.Helper()
	var got []string
	tail.readLines(func(line []byte) { got = append(got, string(line)) })
	if !slices.Equal(got, want) {
		t.Fatalf("got lines %q, want %q", got, want)
	}
}

func TestLineTail_TruncationRefilledToLastCompleteLine(t *testing.T) {
	f := &fakeFile{content: "old1\nhalf"}
	tail, _ := newTestTail(f, 64)
	expectLines(t, tail, "old1")

	f.content = "new1\n"
	expectLines(t, tail, "new1")
	expectLines(t, tail)
}

func TestLineTail_TruncationBetweenStatAndReadDeliversOnce(t *testing.T) {
	f := &fakeFile{content: "old1\nhalf"}
	f.beforeRead = func() error {
		f.content = "new1\n"
		return nil
	}
	tail, _ := newTestTail(f, 64)
	expectLines(t, tail, "new1")
	expectLines(t, tail)
}

func TestLineTail_TruncationAfterReadErrorInOversizedLine(t *testing.T) {
	f := &fakeFile{content: "old1\n" + strings.Repeat("x", 100)}
	tail, logged := newTestTail(f, 16)
	f.beforeRead = func() error {
		if tail.skipping {
			return errors.New("read failed")
		}
		return nil
	}
	expectLines(t, tail, "old1")
	if want := "bufio.Scanner: token too long\nread failed\n"; logged.String() != want {
		t.Fatalf("logged %q, want %q", logged.String(), want)
	}

	f.beforeRead = nil
	f.content = "new1\n"
	expectLines(t, tail, "new1")
	f.content += "new2\n"
	expectLines(t, tail, "new2")
}

func TestLineTail_ReadErrorIsRetriedWithoutLossOrRepeat(t *testing.T) {
	f := &fakeFile{content: "one\ntwo\n"}
	f.beforeRead = func() error { return errors.New("read failed") }
	tail, _ := newTestTail(f, 64)
	expectLines(t, tail)

	f.beforeRead = nil
	expectLines(t, tail, "one", "two")
	expectLines(t, tail)
}

// Every way to cut the input into two writes gives the same lines.
func TestLineTail_AnySplit(t *testing.T) {
	const content = "first\r\n\u00e9t\u00e9\n\nthis line is too long\nlast\n"
	want := []string{"first", "\u00e9t\u00e9", "last"}
	for cut := 0; cut <= len(content); cut++ {
		f := &fakeFile{content: content[:cut]}
		tail, logged := newTestTail(f, 12)
		var got []string
		onLine := func(line []byte) { got = append(got, string(line)) }
		tail.readLines(onLine)
		f.content = content
		tail.readLines(onLine)
		if !slices.Equal(got, want) {
			t.Fatalf("cut at %d: got %q, want %q", cut, got, want)
		}
		if n := strings.Count(logged.String(), "token too long"); n != 1 {
			t.Fatalf("cut at %d: oversized line logged %d times", cut, n)
		}
	}
}
