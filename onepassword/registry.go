package onepassword

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"
)

const dockerHubKey = "https://index.docker.io/v1/"

type registry struct {
	key       string
	authority string
	website   string
}

var errInvalidRegistry = errors.New("invalid Docker registry address")

func parseRegistry(input string) (registry, error) {
	input = strings.TrimSpace(input)
	if !strings.Contains(input, "://") && !strings.HasPrefix(input, "//") {
		input = "//" + input
	}
	u, err := url.Parse(input)
	if err != nil || u.User != nil || u.Hostname() == "" || u.ForceQuery || u.RawQuery != "" || u.Fragment != "" || u.RawPath != "" {
		return registry{}, errInvalidRegistry
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme == "" {
		scheme = "https"
	}
	if scheme != "http" && scheme != "https" {
		return registry{}, errInvalidRegistry
	}
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	authority := host
	if strings.HasPrefix(u.Host, "[") || strings.Contains(host, ":") {
		if net.ParseIP(host) == nil || !strings.Contains(host, ":") || !strings.HasPrefix(u.Host, "[") {
			return registry{}, errInvalidRegistry
		}
		authority = "[" + host + "]"
	}
	if port != "" {
		number, err := strconv.ParseUint(port, 10, 16)
		if err != nil || number == 0 {
			return registry{}, errInvalidRegistry
		}
		authority = net.JoinHostPort(host, port)
	} else if strings.HasSuffix(u.Host, ":") {
		return registry{}, errInvalidRegistry
	}

	hub := port == "" && (host == "docker.io" || host == "index.docker.io" || host == "registry-1.docker.io")
	if hub && scheme != "https" {
		return registry{}, errInvalidRegistry
	}
	switch {
	case hub && (u.Path == "" || u.Path == "/" || u.Path == "/v1" || u.Path == "/v1/"):
		return registry{dockerHubKey, "registry-1.docker.io", dockerHubKey}, nil
	case u.Path == "" || u.Path == "/":
		return registry{authority, authority, scheme + "://" + authority}, nil
	default:
		return registry{}, errInvalidRegistry
	}
}
