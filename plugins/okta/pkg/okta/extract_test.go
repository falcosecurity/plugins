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

package okta

import (
	"io"
	"strings"
	"testing"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
)

type fieldTypesEvent string

func (e fieldTypesEvent) EventNum() uint64      { return 1 }
func (e fieldTypesEvent) Timestamp() uint64     { return 0 }
func (e fieldTypesEvent) Reader() io.ReadSeeker { return strings.NewReader(string(e)) }

type fieldTypesRequest struct {
	sdk.ExtractRequest
	field string
	value interface{}
}

func (r *fieldTypesRequest) Field() string          { return r.field }
func (r *fieldTypesRequest) ArgPresent() bool       { return false }
func (r *fieldTypesRequest) ArgIndex() uint64       { return 0 }
func (r *fieldTypesRequest) SetValue(v interface{}) { r.value = v }

// The values have the JSON types documented for the Okta System Log API.
const fieldTypesLogEvent = `{
	"eventType": "user.session.start",
	"client": {"geographicalContext": {"geolocation": {"lat": 37.77, "lon": -122.41}}},
	"authenticationContext": {"authenticationStep": 0},
	"securityContext": {"asNumber": 394161, "isProxy": true}
}`

func TestExtractFieldValues(t *testing.T) {
	for field, want := range map[string]interface{}{
		"okta.evt.type":            "user.session.start",
		"okta.client.geo.lat":      "37.77",
		"okta.client.geo.lon":      "-122.41",
		"okta.authentication.step": "0",
		"okta.security.asnumber":   uint64(394161),
		"okta.security.isproxy":    "true",
	} {
		req := &fieldTypesRequest{field: field}
		if err := (&Plugin{}).Extract(req, fieldTypesEvent(fieldTypesLogEvent)); err != nil {
			t.Errorf("%s: %v", field, err)
		} else if req.value != want {
			t.Errorf("%s = %#v, want %#v", field, req.value, want)
		}
	}
}

func TestExtractUnknownProxyIsNotSet(t *testing.T) {
	req := &fieldTypesRequest{field: "okta.security.isproxy"}
	if err := (&Plugin{}).Extract(req, fieldTypesEvent(`{"securityContext": {"isProxy": null}}`)); err != nil {
		t.Fatal(err)
	}
	if req.value != nil {
		t.Errorf("okta.security.isproxy = %#v, want not set", req.value)
	}
}

// The SDK panics when the Go type of a value differs from the declared type.
func TestExtractMatchesDeclaredTypes(t *testing.T) {
	p := &Plugin{}
	for _, f := range p.Fields() {
		req := &fieldTypesRequest{field: f.Name}
		if err := p.Extract(req, fieldTypesEvent(fieldTypesLogEvent)); err != nil {
			t.Fatalf("%s: %v", f.Name, err)
		}
		if req.value == nil {
			continue
		}
		var ok bool
		switch f.Type {
		case "string":
			_, ok = req.value.(string)
		case "uint64":
			_, ok = req.value.(uint64)
		}
		if !ok {
			t.Errorf("%s is declared as %s but its value is a %T", f.Name, f.Type, req.value)
		}
	}
}
