package api

import (
	"context"
	"errors"
	"testing"
	"time"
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

func TestL4ReconnectPreservesReplacementAndCanceledCheck(t *testing.T) {
	client := &l4HTTP3Client{created: time.Now()}
	p := &L4Proxy{client: client}
	if err := p.Reconnect(t.Context(), client.created.Add(-time.Second)); err != nil || p.client != client {
		t.Fatal("reset a newer QUIC connection")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := p.Reconnect(ctx, time.Now()); !errors.Is(err, context.Canceled) || p.client != client {
		t.Fatal("canceled check reset the QUIC connection")
	}
}
