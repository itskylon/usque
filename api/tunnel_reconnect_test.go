package api

import (
	"context"
	"errors"
	"testing"
)

func TestTunnelReconnectEvent(t *testing.T) {
	reconnect := make(chan struct{}, 1)
	reconnect <- struct{}{}
	if requested, err := waitTunnelEvent(t.Context(), nil, reconnect); !requested || err != nil {
		t.Fatalf("missing monitor request: %v %v", requested, err)
	}
	close(reconnect)
	failed := make(chan error, 1)
	errLost := errors.New("lost")
	failed <- errLost
	if requested, err := waitTunnelEvent(t.Context(), failed, reconnect); requested || !errors.Is(err, errLost) {
		t.Fatalf("missing tunnel failure: %v %v", requested, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if requested, err := waitTunnelEvent(ctx, nil, nil); requested || !errors.Is(err, context.Canceled) {
		t.Fatalf("unexpected shutdown: %v %v", requested, err)
	}
}
