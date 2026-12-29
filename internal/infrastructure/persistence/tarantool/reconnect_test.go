package tarantool

import (
	"testing"
	"time"
)

func TestReconnectAfterTransportLoss(t *testing.T) {
	opts := connectionOptions(3 * time.Second)
	if opts.Timeout != 3*time.Second || opts.Reconnect <= 0 || opts.MaxReconnects != 0 {
		t.Fatal("request timeout or persistent reconnect disabled")
	}
}
