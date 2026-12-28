package api

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"
)

type blockedFeedbackDevice struct {
	TunnelDevice
	entered chan struct{}
	drained chan struct{}
	err     error
}

func (d *blockedFeedbackDevice) WritePacket([]byte) error {
	select {
	case <-d.entered:
	default:
		close(d.entered)
	}
	<-d.drained
	return d.err
}

func TestNetstackFeedbackDoesNotBlockTUNReader(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	dev := &blockedFeedbackDevice{entered: make(chan struct{}), drained: make(chan struct{}), err: errors.New("test write error")}
	var wg sync.WaitGroup
	failures := make(chan error, 1)
	send := netstackFeedback(ctx, &wg, dev, failures)
	done := make(chan struct{})
	go func() {
		send([]byte{1})
		<-dev.entered
		// Even a full feedback queue must let the reader return to ReadPacket.
		for range 64 {
			send([]byte{2})
		}
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("feedback blocked the TUN reader")
	}
	close(dev.drained)
	select {
	case err := <-failures:
		if !errors.Is(err, dev.err) {
			t.Errorf("lost write error: %v", err)
		}
	case <-time.After(time.Second):
		t.Error("feedback error did not reach supervisor")
	}
	cancel()
	wg.Wait()
}
