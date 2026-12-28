package cmd

import (
	"encoding/base64"
	"errors"
	"net/netip"

	"github.com/Diniboy1123/usque/config"
	"github.com/Diniboy1123/usque/models"
)

// Cloudflare returns either a bare address or a socket, including :443 for
// single-stack enterprise peers. The tunnel commands select the port separately.
func peerAddr(value string) netip.Addr {
	if endpoint, err := netip.ParseAddrPort(value); err == nil {
		return endpoint.Addr()
	}
	ip, _ := netip.ParseAddr(value)
	return ip
}

func publicIngress(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsPrivate() {
		return false
	}
	for _, prefix := range []string{
		"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4",
	} {
		if netip.MustParsePrefix(prefix).Contains(ip) {
			return false
		}
	}
	return true
}

func enrollmentConfig(data *models.AccountData, privateKey []byte, token, team string) (config.Config, error) {
	var cfg config.Config
	if len(data.Config.Peers) == 0 {
		return cfg, errors.New("missing MASQUE peer")
	}
	peer := data.Config.Peers[0]
	v4, v6 := peerAddr(peer.Endpoint.V4), peerAddr(peer.Endpoint.V6)
	if !v4.Is4() || (peer.Endpoint.V6 != "" && (!v6.Is6() || v6.Is4In6() || v6.Zone() != "")) {
		return cfg, errors.New("invalid MASQUE endpoint address")
	}
	if team != "" {
		singleStack := publicIngress(v4) && peer.Endpoint.V4 == v4.String()+":443" && peer.Endpoint.V6 == "[::]:0"
		dualStack := netip.MustParsePrefix("162.159.197.0/24").Contains(v4) && netip.MustParsePrefix("2606:4700:102::/48").Contains(v6)
		if !singleStack && !dualStack {
			return cfg, errors.New("unexpected Zero Trust ingress")
		}
	}
	cfg = config.Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(privateKey),
		EndpointV4:     v4.String(),
		EndpointH2V4:   config.DefaultEndpointH2V4,
		EndpointH2V6:   config.DefaultEndpointH2V6,
		EndpointPubKey: peer.PublicKey,
		ID:             data.ID, AccessToken: token, Organization: team,
		IPv4: data.Config.Interface.Addresses.V4,
		IPv6: data.Config.Interface.Addresses.V6,
	}
	if v6.IsValid() && !v6.IsUnspecified() {
		cfg.EndpointV6 = v6.String()
	}
	if team != "" {
		addr4, _ := netip.ParseAddr(cfg.IPv4)
		addr6, _ := netip.ParseAddr(cfg.IPv6)
		if !addr4.Is4() || !addr6.Is6() || addr6.Is4In6() || addr6.Zone() != "" || addr4.IsUnspecified() || addr6.IsUnspecified() {
			return config.Config{}, errors.New("invalid Zero Trust interface addresses")
		}
		if _, err := cfg.GetEcEndpointPublicKey(); err != nil {
			return config.Config{}, errors.New("invalid MASQUE peer public key")
		}
	}
	return cfg, nil
}
