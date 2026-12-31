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
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"os"
)

type tailedFile interface {
	io.ReaderAt
	Stat() (os.FileInfo, error)
}

// lineTail reads the complete lines appended to a file. A line without its
// newline stays unread until the newline arrives.
type lineTail struct {
	file        tailedFile
	maxLineSize int
	logger      *log.Logger

	// lineStart is where the first line not yet delivered starts.
	lineStart int64
	// readEnd is the furthest position read. Only reads move it forward, so a
	// file smaller than readEnd was truncated.
	readEnd int64
	// skipping is set while lineStart is inside a line longer than maxLineSize.
	skipping bool
}

func newLineTail(file tailedFile, start int64, maxLineSize int, logger *log.Logger) *lineTail {
	return &lineTail{file: file, maxLineSize: maxLineSize, logger: logger, lineStart: start, readEnd: start}
}

// lineTailReader reads the tailed file from pos onwards.
type lineTailReader struct {
	tail *lineTail
	pos  int64
}

func (r *lineTailReader) Read(p []byte) (int, error) {
	n, err := r.tail.file.ReadAt(p, r.pos)
	r.pos += int64(n)
	r.tail.readEnd = max(r.tail.readEnd, r.pos)
	return n, err
}

// readLines calls onLine with every non-empty line completed since the last
// call. The line is only valid during the call.
func (t *lineTail) readLines(onLine func([]byte)) {
	// Detect file truncation (e.g. logrotate copytruncate)
	if info, err := t.file.Stat(); err == nil && info.Size() < t.readEnd {
		t.lineStart, t.readEnd, t.skipping = 0, 0, false
	}
	for {
		if t.skipping {
			t.skipToNewline()
			if t.skipping {
				return
			}
		}
		reader := &lineTailReader{tail: t, pos: t.lineStart}
		scanner := bufio.NewScanner(reader)
		scanner.Buffer(nil, t.maxLineSize)
		scanner.Split(func(data []byte, atEOF bool) (int, []byte, error) {
			i := bytes.IndexByte(data, '\n')
			if i < 0 {
				return 0, nil, nil
			}
			t.lineStart += int64(i + 1)
			return i + 1, bytes.TrimSuffix(data[:i], []byte("\r")), nil
		})
		for scanner.Scan() {
			if line := scanner.Bytes(); len(line) > 0 {
				onLine(line)
			}
		}
		err := scanner.Err()
		if err != nil {
			t.logger.Println(err.Error())
		}
		if !errors.Is(err, bufio.ErrTooLong) {
			return
		}
		// Everything read after lineStart belongs to the oversized line.
		t.lineStart = reader.pos
		t.skipping = true
	}
}

// skipToNewline moves lineStart past the next newline, or to the end of the
// file if there is none yet.
func (t *lineTail) skipToNewline() {
	reader := &lineTailReader{tail: t, pos: t.lineStart}
	var buf [32 * 1024]byte
	for {
		n, err := reader.Read(buf[:])
		if i := bytes.IndexByte(buf[:n], '\n'); i >= 0 {
			t.lineStart += int64(i + 1)
			t.skipping = false
			return
		}
		t.lineStart += int64(n)
		if err != nil {
			if err != io.EOF {
				t.logger.Println(err.Error())
			}
			return
		}
	}
}
