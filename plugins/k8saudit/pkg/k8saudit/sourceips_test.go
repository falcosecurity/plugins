// SPDX-License-Identifier: Apache-2.0
/*
Copyright (C) 2027 The Falco Authors.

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
	"testing"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
	"github.com/valyala/fastjson"
)

func Test_ExtractSourceIPs(t *testing.T) {
	e := &Plugin{}

	// A real k8s audit event carries sourceIPs at the top level of the Event object,
	// not under requestObject.rules.
	event := `{"kind":"Event","apiVersion":"audit.k8s.io/v1","level":"Metadata",` +
		`"auditID":"4d3f5a2b-6c1d-4e2a-9b3f-8a2c1d0e5f67","stage":"ResponseComplete",` +
		`"sourceIPs":["10.0.0.1","10.0.0.2"],` +
		`"user":{"username":"test"},"objectRef":{"resource":"pods"},"responseStatus":{"code":200}}`

	v, err := fastjson.Parse(event)
	if err != nil {
		t.Fatal(err)
	}
	req := &capturingRequest{testExtractRequest: testExtractRequest{field: "ka.sourceips", fieldType: sdk.FieldTypeCharBuf, isList: true}}
	if err := e.ExtractFromJSON(req, v); err != nil {
		t.Fatalf("extract error: %v", err)
	}
	ips, ok := req.captured.([]string)
	if !ok {
		t.Fatalf("expected []string, got %T", req.captured)
	}
	for _, want := range []string{"10.0.0.1", "10.0.0.2"} {
		found := false
		for _, ip := range ips {
			if ip == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing source IP %q in %v", want, ips)
		}
	}
}
