// Package checks runs active, read-only network diagnostics.
package checks

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
)

// Mode is how TLS is started on an endpoint.
type Mode string

const (
	ModeLDAP  Mode = "ldap"  // plaintext, optionally upgraded with StartTLS
	ModeLDAPS Mode = "ldaps" // TLS from the first byte
)

// Endpoint is one LDAP service to test.
type Endpoint struct {
	Host       string // address or name to connect to
	ServerName string // name the certificate must cover
	Port       int
	Mode       Mode
	// Local marks an automatic probe of this host. The name clients use is
	// then unknown, so name and reachability results are less certain.
	Local bool
	// Auto marks a standard port to discover before probing.
	Auto bool
}

func (e Endpoint) Address() string { return net.JoinHostPort(e.Host, strconv.Itoa(e.Port)) }
func (e Endpoint) String() string  { return string(e.Mode) + "://" + e.Address() }

var wellKnown = map[int]Mode{389: ModeLDAP, 3268: ModeLDAP, 636: ModeLDAPS, 3269: ModeLDAPS}

// ParseTarget accepts host, host:port or ldap[s]://host[:port].
// A bare host means ports 389 and 636.
func ParseTarget(s string) ([]Endpoint, error) {
	var scheme Mode
	hostport := s
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil {
			return nil, fmt.Errorf("invalid target: %w", err)
		}
		if u.User != nil {
			return nil, errors.New("targets must not contain credentials")
		}
		scheme = Mode(strings.ToLower(u.Scheme))
		if scheme != ModeLDAP && scheme != ModeLDAPS {
			return nil, fmt.Errorf("unsupported scheme %q", u.Scheme)
		}
		if (u.Path != "" && u.Path != "/") || u.RawQuery != "" {
			return nil, errors.New("target must be only a host and port")
		}
		hostport = u.Host
	}

	host, portText, err := net.SplitHostPort(hostport)
	if err != nil { // no port
		host, portText = strings.TrimSuffix(strings.TrimPrefix(hostport, "["), "]"), ""
		if strings.Contains(host, ":") && net.ParseIP(host) == nil {
			return nil, fmt.Errorf("invalid target %q", s)
		}
	}
	if host == "" || strings.ContainsAny(host, " /\\@?#") {
		return nil, fmt.Errorf("invalid host in target %q", s)
	}
	ep := Endpoint{Host: host, ServerName: host, Mode: scheme}
	if portText == "" {
		switch scheme {
		case ModeLDAP:
			ep.Port = 389
		case ModeLDAPS:
			ep.Port = 636
		default:
			return StandardEndpoints(host, host, false), nil
		}
		return []Endpoint{ep}, nil
	}
	ep.Port, err = strconv.Atoi(portText)
	if err != nil || ep.Port < 1 || ep.Port > 65535 {
		return nil, fmt.Errorf("invalid port %q", portText)
	}
	if ep.Mode == "" {
		mode, ok := wellKnown[ep.Port]
		if !ok {
			return nil, fmt.Errorf("port %d: use ldap:// or ldaps:// to state the mode", ep.Port)
		}
		ep.Mode = mode
	}
	return []Endpoint{ep}, nil
}

// StandardPorts are LDAP, LDAPS and the two Global Catalog ports.
var StandardPorts = []int{389, 636, 3268, 3269}

// StandardEndpoints returns every standard LDAP port of one host.
func StandardEndpoints(host, serverName string, local bool) []Endpoint {
	var out []Endpoint
	for _, p := range StandardPorts {
		out = append(out, Endpoint{Host: host, ServerName: serverName, Port: p,
			Mode: wellKnown[p], Local: local, Auto: true})
	}
	return out
}
