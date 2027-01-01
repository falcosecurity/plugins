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

package cloudtrail

import (
	"io"
	"strings"
	"testing"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
)

type testEventReader struct {
	data string
}

func (e *testEventReader) EventNum() uint64      { return 1 }
func (e *testEventReader) Timestamp() uint64     { return 0 }
func (e *testEventReader) Reader() io.ReadSeeker { return strings.NewReader(e.data) }

// testExtractRequest implements the parts of sdk.ExtractRequest that Extract uses.
type testExtractRequest struct {
	sdk.ExtractRequest
	field     string
	fieldType uint32
	value     interface{}
}

func (r *testExtractRequest) Field() string              { return r.field }
func (r *testExtractRequest) FieldType() uint32          { return r.fieldType }
func (r *testExtractRequest) IsList() bool               { return false }
func (r *testExtractRequest) SetValue(v interface{})     { r.value = v }
func (r *testExtractRequest) WantOffset() bool           { return true }
func (r *testExtractRequest) SetValueOffset(_, _ uint32) {}

func TestExtract(t *testing.T) {
	tests := []struct {
		name      string
		field     string
		fieldType uint32
		event     string
		expected  interface{}
	}{
		{
			name:      "document name of an SSM request",
			field:     "ct.request.documentname",
			fieldType: sdk.FieldTypeCharBuf,
			event:     `{"eventName":"StartSession","requestParameters":{"target":"i-0123456789abcdef0","documentName":"AWS-StartPortForwardingSession"}}`,
			expected:  "AWS-StartPortForwardingSession",
		},
		{
			name:      "console session as a string",
			field:     "ct.sessioncredentialfromconsole",
			fieldType: sdk.FieldTypeCharBuf,
			event:     `{"eventName":"CreateBucket","sessionCredentialFromConsole":"true"}`,
			expected:  "true",
		},
		{
			name:      "console session as a boolean",
			field:     "ct.sessioncredentialfromconsole",
			fieldType: sdk.FieldTypeCharBuf,
			event:     `{"eventName":"CreateBucket","sessionCredentialFromConsole":true}`,
			expected:  "true",
		},
		{
			name:      "service event details are an object",
			field:     "ct.serviceeventdetails",
			fieldType: sdk.FieldTypeCharBuf,
			event:     `{"eventName":"RotateKey","serviceEventDetails":{"keyId":"1234abcd"}}`,
			expected:  `{"keyId":"1234abcd"}`,
		},
		{
			name:      "edge device details are an object",
			field:     "ct.edgedevicedetails",
			fieldType: sdk.FieldTypeCharBuf,
			event:     `{"eventName":"PutObject","edgeDeviceDetails":{"type":"outposts","deviceId":"op-01ac5d28a6a232904"}}`,
			expected:  `{"type":"outposts","deviceId":"op-01ac5d28a6a232904"}`,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := &testExtractRequest{field: tt.field, fieldType: tt.fieldType}
			if err := new(Plugin).Extract(req, &testEventReader{data: tt.event}); err != nil {
				t.Fatal(err)
			}
			if req.value != tt.expected {
				t.Errorf("%s: got %v, want %v", tt.field, req.value, tt.expected)
			}
		})
	}
}
