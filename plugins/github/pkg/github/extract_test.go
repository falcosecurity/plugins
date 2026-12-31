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

package github

import (
	"testing"

	"github.com/valyala/fastjson"
)

func TestListFieldsAcrossCommitsAndFiles(t *testing.T) {
	const event = `{
		"repository": {"html_url": "https://github.com/org/repo"},
		"head_commit": {"id": "abc"},
		"commits": [
			{"added": ["a1", "a2"], "modified": ["m1"], "removed": []},
			{"added": [], "modified": [], "removed": ["r1"]},
			{"added": ["a3"], "modified": ["m2"], "removed": ["r2"]}
		],
		"files": [
			{"name": "f1", "matches": [{"desc": "AWS key", "line": 1}, {"desc": "GitHub token", "line": 2}]},
			{"name": "f2", "matches": []},
			{"name": "f3", "matches": [{"desc": "Slack token", "line": 3}]}
		]
	}`
	jdata, err := fastjson.Parse(event)
	if err != nil {
		t.Fatal(err)
	}

	for field, want := range map[string]string{
		"github.commit.added":                 "a1,a2,a3",
		"github.commit.modified":              "m1,m2",
		"github.commit.removed":               "r1,r2",
		"github.diff.committed_secrets.desc":  "AWS key,GitHub token,Slack token",
		"github.diff.committed_secrets.files": "f1,f1,f3",
		"github.diff.committed_secrets.lines": "1,2,3",
		"github.diff.committed_secrets.links": "https://github.com/org/repo/blob/abc/f1/#L1," +
			"https://github.com/org/repo/blob/abc/f1/#L2," +
			"https://github.com/org/repo/blob/abc/f3/#L3",
	} {
		if present, got := getfieldStr(jdata, field); !present || got != want {
			t.Errorf("%s = %q (present: %v), want %q", field, got, present, want)
		}
	}
}
