package main

import "strings"

const (
	maxAllowedHosts          = 32
	maxCampusHostnameBytes   = 253
	maxAllowedHostsWireBytes = maxAllowedHosts*(maxCampusHostnameBytes+1) - 1
)

// The app sends bare hostnames separated by newlines. Do not normalize or fall
// back to a default here: invalid input must not start a VPN session.
func parseAllowedHosts(wire string) map[string]struct{} {
	if len(wire) == 0 || len(wire) > maxAllowedHostsWireBytes {
		return nil
	}
	allowed := make(map[string]struct{})
	for {
		host, rest, more := strings.Cut(wire, "\n")
		if !validCampusHostname(host) {
			return nil
		}
		allowed[host] = struct{}{}
		if len(allowed) > maxAllowedHosts {
			return nil
		}
		if !more {
			return allowed
		}
		wire = rest
	}
}

func validCampusHostname(host string) bool {
	prefix, ok := strings.CutSuffix(host, ".ntut.edu.tw")
	if !ok || len(host) > maxCampusHostnameBytes {
		return false
	}
	for {
		label, rest, more := strings.Cut(prefix, ".")
		if len(label) == 0 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := range len(label) {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
				return false
			}
		}
		if !more {
			return true
		}
		prefix = rest
	}
}
