package httpclient

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/example/auth-service/internal/domain"
)

type approvalTransportFunc func(*http.Request) (*http.Response, error)

func (f approvalTransportFunc) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

type approvalTestBody struct {
	io.Reader
	closeErr error
	closed   int
}

func (b *approvalTestBody) Close() error {
	b.closed++
	return b.closeErr
}

func TestMentorApprovalResponseClose(t *testing.T) {
	closeErr := errors.New("response close failed")
	for _, tc := range []struct {
		name     string
		status   int
		closeErr error
		want     error
	}{
		{"valid approval", http.StatusOK, nil, nil},
		{"unavailable on close", http.StatusOK, closeErr, domain.ErrMCPMentorUnavailable},
		{"retain denial on close", http.StatusForbidden, closeErr, domain.ErrMCPMentorDenied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := &approvalTestBody{
				Reader:   strings.NewReader(`{"schema":"mentor-mcp-approval.v1","mentor_id":"mentor","approved":true}`),
				closeErr: tc.closeErr,
			}
			client := MCPMentorApprovalClient{
				endpoint: "https://mentor.test/approval",
				client: &http.Client{Transport: approvalTransportFunc(func(*http.Request) (*http.Response, error) {
					return &http.Response{
						StatusCode: tc.status,
						Header:     http.Header{"Content-Type": {"application/json"}},
						Body:       body,
					}, nil
				})},
			}
			err := client.Approved(context.Background(), "proof", "mentor")
			if !errors.Is(err, tc.want) || body.closed != 1 {
				t.Fatalf("Approved returned %v, want %v; body closed %d times", err, tc.want, body.closed)
			}
		})
	}
}
