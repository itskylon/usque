package internal

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestSOCKS5UsesGatewayForTCPAndUDP(t *testing.T) {
	stop := errors.New("Gateway DNS refused")
	const target = "service.test:8443"
	var calls []string
	dial := func(_ context.Context, network, address string) (net.Conn, error) {
		if address != target {
			t.Fatal("proxy resolved a hostname before the Gateway dialer")
		}
		calls = append(calls, network)
		return nil, stop
	}
	s := SOCKS5Server{cfg: SOCKS5Config{DialTCP: dial, DialUDP: dial}}
	if _, err := s.dialTCP("tcp", "", target); !errors.Is(err, stop) {
		t.Error("lost Gateway TCP error")
	}
	if _, err := s.dialUDP("udp", "", target); !errors.Is(err, stop) {
		t.Error("lost Gateway UDP error")
	}
	if len(calls) != 2 || calls[0] != "tcp" || calls[1] != "udp" {
		t.Fatalf("unexpected dials %v", calls)
	}
}
