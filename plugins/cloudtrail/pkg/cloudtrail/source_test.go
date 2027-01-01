package cloudtrail

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
)

func TestExtractRecordStrings(t *testing.T) {
	tests := []struct {
		name     string
		payload  string
		expected []string
	}{
		{
			name:    "ignores braces inside strings",
			payload: `{"Records":[{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","msg":"contains { and }"},{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z","msg":"second record"}]}`,
			expected: []string{
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","msg":"contains { and }"}`,
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z","msg":"second record"}`,
			},
		},
		{
			name:    "handles escaped quotes and backslashes",
			payload: `{"Records":[{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","msg":"escaped quote: \" and path: C:\\temp\\{dir}"},{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z"}]}`,
			expected: []string{
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","msg":"escaped quote: \" and path: C:\\temp\\{dir}"}`,
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z"}`,
			},
		},
		{
			name:    "handles nested objects and arrays",
			payload: `{"Records":[{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","requestParameters":{"items":["{literal}",{"nested":true}],"note":"prefix } suffix"}},{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z","resources":[{"arn":"arn:aws:s3:::example"}]}]}`,
			expected: []string{
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:00Z","requestParameters":{"items":["{literal}",{"nested":true}],"note":"prefix } suffix"}}`,
				`{"eventType":"AwsApiCall","eventTime":"2025-01-01T00:00:01Z","resources":[{"arn":"arn:aws:s3:::example"}]}`,
			},
		},
		{
			name:     "returns no records for empty array",
			payload:  `{"Records":[]}`,
			expected: []string{},
		},
		{
			name:    "does not emit incomplete trailing record",
			payload: `{"Records":[{"eventType":"AwsApiCall","msg":"complete"},{"eventType":"AwsApiCall","msg":"unterminated {`,
			expected: []string{
				`{"eventType":"AwsApiCall","msg":"complete"}`,
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var records [][]byte
			extractRecordStrings([]byte(tt.payload), &records)

			if len(records) != len(tt.expected) {
				t.Fatalf("expected %d records, got %d", len(tt.expected), len(records))
			}

			for i, record := range records {
				if string(record) != tt.expected[i] {
					t.Fatalf("record %d mismatch: got %q want %q", i, string(record), tt.expected[i])
				}
			}
		})
	}
}

// Regions are listed concurrently, and every file they return must be kept.
func TestOpenS3KeepsFilesOfAllRegions(t *testing.T) {
	const (
		regions        = 16
		filesPerRegion = 1000
		rounds         = 3
		trailPrefix    = "trail/AWSLogs/111111111111/CloudTrail/"
	)

	for round := 0; round < rounds; round++ {
		// Answer the region listings together, so that their results are
		// processed at the same time.
		var pending sync.WaitGroup
		pending.Add(regions)

		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			prefix := r.URL.Query().Get("prefix")

			var body strings.Builder
			body.WriteString(`<ListBucketResult><IsTruncated>false</IsTruncated>`)
			if prefix == trailPrefix {
				for i := 0; i < regions; i++ {
					fmt.Fprintf(&body, `<CommonPrefixes><Prefix>%sregion-%d/</Prefix></CommonPrefixes>`, prefix, i)
				}
			} else {
				for i := 0; i < filesPerRegion; i++ {
					fmt.Fprintf(&body, `<Contents><Key>%s%d.json.gz</Key></Contents>`, prefix, i)
				}
				pending.Done()
				pending.Wait()
			}
			body.WriteString(`</ListBucketResult>`)
			fmt.Fprint(w, body.String())
		}))

		oCtx := &PluginInstance{config: PluginConfig{S3DownloadConcurrency: regions}}
		oCtx.s3.client = s3.New(s3.Options{
			Region:       "us-east-1",
			BaseEndpoint: aws.String(srv.URL),
			UsePathStyle: true,
			Credentials:  aws.AnonymousCredentials{},
		})
		err := oCtx.openS3("s3://bucket/" + trailPrefix)
		srv.Close()
		if err != nil {
			t.Fatal(err)
		}

		names := make(map[string]struct{})
		for _, f := range oCtx.files {
			names[f.name] = struct{}{}
		}
		if len(names) != regions*filesPerRegion {
			t.Errorf("round %d: got %d files, want %d", round, len(names), regions*filesPerRegion)
		}
	}
}
