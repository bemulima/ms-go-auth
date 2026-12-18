//go:build erl_student_test

package erlstudent

import (
	"context"
	"errors"
	"net"
	"os"
	"testing"
	"time"
)

func TestServeListener(t *testing.T) {
	for _, tc := range []struct {
		name     string
		duration time.Duration
		want     error
	}{
		{"deadline", 30 * time.Millisecond, context.DeadlineExceeded},
		{"cancel", time.Second, context.Canceled},
		{"closed", time.Second, denied},
	} {
		t.Run(tc.name, func(t *testing.T) {
			// Keep the Unix socket path below the platform limit.
			dir, err := os.MkdirTemp(".", "listener-")
			if err != nil {
				t.Fatal(err)
			}
			defer os.RemoveAll(dir)
			listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: dir + "/api.sock", Net: "unix"})
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), tc.duration)
			defer cancel()
			switch tc.name {
			case "cancel":
				defer time.AfterFunc(10*time.Millisecond, cancel).Stop()
			case "closed":
				defer time.AfterFunc(10*time.Millisecond, func() { _ = listener.Close() }).Stop()
			}
			if err := new(API).Serve(ctx, listener); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
}
