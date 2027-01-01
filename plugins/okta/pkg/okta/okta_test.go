package okta

import (
	"bytes"
	"io"
	"testing"

	"github.com/falcosecurity/plugin-sdk-go/pkg/sdk"
)

type testEventReader struct {
	num  uint64
	data []byte
}

func (e *testEventReader) EventNum() uint64      { return e.num }
func (e *testEventReader) Timestamp() uint64     { return 0 }
func (e *testEventReader) Reader() io.ReadSeeker { return bytes.NewReader(e.data) }

type testExtractRequest struct {
	sdk.ExtractRequest
	field string
	value interface{}
	set   bool
}

func (r *testExtractRequest) Field() string { return r.field }
func (r *testExtractRequest) SetValue(v interface{}) {
	r.value = v
	r.set = true
}

func extract(t *testing.T, p *Plugin, evt sdk.EventReader, field string) (interface{}, bool) {
	t.Helper()
	req := &testExtractRequest{field: field}
	if err := p.Extract(req, evt); err != nil {
		t.Fatalf("extract %s: %v", field, err)
	}
	return req.value, req.set
}

// Fields that are null or absent in an event must not keep the values of the
// previously extracted event.
func TestExtractDoesNotLeakPreviousEvent(t *testing.T) {
	p := &Plugin{}

	first := &testEventReader{num: 1, data: []byte(`{
		"eventType": "user.session.start",
		"outcome": {"result": "FAILURE", "reason": "INVALID_CREDENTIALS"},
		"client": {"geographicalContext": {"country": "Testland"}},
		"target": [{"type": "User", "displayName": "Test User"}]
	}`)}
	second := &testEventReader{num: 2, data: []byte(`{
		"eventType": "user.session.start",
		"outcome": {"result": "SUCCESS", "reason": null},
		"client": {"geographicalContext": null}
	}`)}

	for field, want := range map[string]string{
		"okta.reason":             "INVALID_CREDENTIALS",
		"okta.client.geo.country": "Testland",
		"okta.target.user.name":   "Test User",
	} {
		if got, _ := extract(t, p, first, field); got != want {
			t.Fatalf("first event %s = %v, want %q", field, got, want)
		}
	}

	for _, field := range []string{"okta.reason", "okta.client.geo.country"} {
		if got, _ := extract(t, p, second, field); got != "" {
			t.Errorf("second event %s = %v, want empty", field, got)
		}
	}
	if got, set := extract(t, p, second, "okta.target.user.name"); set {
		t.Errorf("second event okta.target.user.name = %v, want not set", got)
	}
}
