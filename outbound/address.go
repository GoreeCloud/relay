package outbound

import (
	"errors"
	"fmt"
	"net/netip"
	"syscall"
)

var errDestination = errors.New("destination not permitted")

func prefixes(list ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(list))
	for i, s := range list {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

var (
	// Never public. Based on the IANA special-purpose address registries.
	reserved4 = prefixes("0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16",
		"172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16",
		"198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/4", "240.0.0.0/4")
	// IPv6 is public only inside global unicast, minus tunnels that embed IPv4
	// addresses, protocol assignments and documentation ranges.
	global6   = netip.MustParsePrefix("2000::/3")
	reserved6 = prefixes("2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20")
	// The only space an operator may open. Link-local, which holds cloud metadata
	// services, is deliberately absent.
	openable = prefixes("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
		"127.0.0.0/8", "::1/128", "fc00::/7")
)

func contains(list []netip.Prefix, a netip.Addr) bool {
	for _, p := range list {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

func permitted(a netip.Addr, private []netip.Prefix) bool {
	if a.Zone() != "" {
		return false
	}
	a = a.Unmap()
	if contains(private, a) {
		return true
	}
	if a.Is4() {
		return !contains(reserved4, a)
	}
	return global6.Contains(a) && !contains(reserved6, a)
}

func checkPrivate(list []netip.Prefix) error {
	for _, p := range list {
		ok := false
		for _, o := range openable {
			ok = ok || (p.IsValid() && p == p.Masked() && o.Bits() <= p.Bits() && o.Contains(p.Addr()))
		}
		if !ok {
			return fmt.Errorf("outbound: %v is not a private network that can be opened", p)
		}
	}
	return nil
}

// guard runs after name resolution and immediately before each connect, so the
// address checked is the address used.
func guard(private []netip.Prefix, ports []uint16) func(string, string, syscall.RawConn) error {
	return func(_, address string, _ syscall.RawConn) error {
		ap, err := netip.ParseAddrPort(address)
		if err != nil || !permitted(ap.Addr(), private) {
			return errDestination
		}
		for _, port := range ports {
			if ap.Port() == port {
				return nil
			}
		}
		return errDestination
	}
}
