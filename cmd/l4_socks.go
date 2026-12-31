package cmd

import (
	"log"
	"net"

	"github.com/Diniboy1123/usque/internal"
	"github.com/spf13/cobra"
)

var l4SocksCmd = &cobra.Command{
	Use:           "l4-socks",
	Short:         "Expose Warp as an L4 TCP-only SOCKS5 proxy",
	Long:          "TCP-only SOCKS5 proxy using direct HTTP/3 CONNECT streams. Doesn't require elevated privileges.",
	SilenceUsage:  true,
	SilenceErrors: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		opts, dial, err := buildL4Proxy(cmd, "l4-socks")
		if err != nil {
			return err
		}

		addr := net.JoinHostPort(opts.bind, opts.port)
		server, err := internal.NewSOCKS5Server(internal.SOCKS5Config{
			OnListening: func(addr net.Addr) func() { return startProxyControl(cmd, addr, nil, opts.policy) },
			Addr:        addr,
			Username:    opts.username,
			Password:    opts.password,
			DialTCP:     dial,
			TCPOnly:     true,
			Logger:      log.Default(),
		})
		if err != nil {
			return err
		}

		log.Printf("L4 SOCKS proxy listening on %s", addr)
		return server.Start()
	},
}

func init() {
	addL4ProxyFlags(l4SocksCmd, "1080", "SOCKS")
	rootCmd.AddCommand(l4SocksCmd)
}
