package config

import (
	"fmt"
	"strconv"
	"strings"
)

// The protocols a security group rule may have.
const (
	ProtocolTCP  = "tcp"
	ProtocolUDP  = "udp"
	ProtocolICMP = "icmp"
)

// PortRange is a protocol and, unless it is ICMP, a range of ports.
type PortRange struct {
	Protocol string
	Min, Max int
}

// Contains reports whether other lies wholly inside r.
func (r PortRange) Contains(other PortRange) bool {
	return r.Protocol == other.Protocol && other.Min >= r.Min && other.Max <= r.Max
}

// Ports is the range as it is written: "22", "8000-8999", or "" for ICMP.
func (r PortRange) Ports() string {
	switch {
	case r.Protocol == ProtocolICMP:
		return ""
	case r.Min == r.Max:
		return strconv.Itoa(r.Min)
	}
	return fmt.Sprintf("%d-%d", r.Min, r.Max)
}

// NewPortRange reads a protocol ("" is tcp) and a port or a range of ports,
// which ICMP does not have.
func NewPortRange(protocol, ports string) (PortRange, error) {
	switch protocol {
	case "":
		protocol = ProtocolTCP
	case ProtocolTCP, ProtocolUDP:
	case ProtocolICMP:
		if ports != "" {
			return PortRange{}, fmt.Errorf("icmp has no port")
		}
		return PortRange{Protocol: protocol}, nil
	default:
		return PortRange{}, fmt.Errorf("the protocol must be tcp, udp or icmp")
	}
	first, last, isRange := strings.Cut(ports, "-")
	if !isRange {
		last = first
	}
	low, errLow := portNumber(first)
	high, errHigh := portNumber(last)
	if errLow != nil || errHigh != nil || low > high {
		return PortRange{}, fmt.Errorf("the port must be a number from 1 to 65535 or a range such as 8000-8999")
	}
	return PortRange{Protocol: protocol, Min: low, Max: high}, nil
}

func portNumber(text string) (int, error) {
	n, err := strconv.ParseUint(text, 10, 16)
	if err != nil || n == 0 {
		return 0, fmt.Errorf("not a port number")
	}
	return int(n), nil
}

// ParseIngressPorts reads an entry of allowed_ingress_ports: "8080",
// "8000-8999", "udp/53" or "icmp".
func ParseIngressPorts(entry string) (PortRange, error) {
	if entry == ProtocolICMP {
		return PortRange{Protocol: ProtocolICMP}, nil
	}
	protocol, ports, found := strings.Cut(entry, "/")
	if !found {
		protocol, ports = ProtocolTCP, entry
	}
	if protocol == "" || protocol == ProtocolICMP {
		return PortRange{}, fmt.Errorf("write an entry as 8080, 8000-8999, udp/53 or icmp")
	}
	return NewPortRange(protocol, ports)
}
