//go:build !darwin && !linux

package cmd

import (
	"net"

	"github.com/spf13/cobra"
)

func startControl(*cobra.Command, net.Addr) func() { return func() {} }

func startMonitoredControl(*cobra.Command, net.Addr, *healthMonitor, *gatewayPolicy) func() {
	return func() {}
}
