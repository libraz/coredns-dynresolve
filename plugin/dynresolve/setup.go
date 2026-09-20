// SPDX-License-Identifier: Apache-2.0

package dynresolve

import (
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/coredns/caddy"
	"github.com/coredns/coredns/core/dnsserver"
	"github.com/coredns/coredns/plugin"
	clog "github.com/coredns/coredns/plugin/pkg/log"
	"golang.org/x/time/rate"
)

const pluginName = "dynresolve"

var log = clog.NewWithPlugin(pluginName)

func init() { plugin.Register(pluginName, setup) }

func setup(c *caddy.Controller) error {
	cfg, err := parseConfig(c)
	if err != nil {
		return plugin.Error(pluginName, err)
	}

	store := NewStateStore()
	cache := NewCache(cfg.cacheTTL)

	d := &DynResolve{
		source:     store,
		cache:      cache,
		fallbackIP: cfg.fallbackIP,
		ttl:        cfg.ttl,
		zone:       dnsserver.GetConfig(c).Zone,
	}

	apiCfg := apiConfig{
		listenAddr:  cfg.apiListenAddr,
		token:       cfg.apiToken,
		allowedNets: cfg.apiAllowedCIDRs,
		rateLimit:   rate.Limit(cfg.apiRateLimit),
		tlsCert:     cfg.apiTLSCert,
		tlsKey:      cfg.apiTLSKey,
		zone:        dnsserver.GetConfig(c).Zone,
		persistPath: cfg.apiPersistPath,
	}
	apiServer := NewAPIServer(apiCfg, store)

	c.OnStartup(func() error {
		apiServer.LoadState()
		return apiServer.Start()
	})

	c.OnShutdown(func() error {
		cache.Stop()
		return apiServer.Stop()
	})

	dnsserver.GetConfig(c).AddPlugin(func(next plugin.Handler) plugin.Handler {
		d.Next = next
		return d
	})

	return nil
}

// config holds the parsed Corefile configuration for the plugin.
type config struct {
	ttl        uint32
	cacheTTL   time.Duration
	fallbackIP net.IP
	// API configuration
	apiListenAddr   string
	apiToken        string
	apiAllowedCIDRs []*net.IPNet
	apiRateLimit    float64
	apiTLSCert      string
	apiTLSKey       string
	apiPersistPath  string
}

// defaultConfig returns the configuration with default values.
func defaultConfig() config {
	return config{
		ttl:          5,
		cacheTTL:     100 * time.Millisecond,
		apiRateLimit: 10,
	}
}

// parseConfig parses the Corefile configuration block for the plugin.
func parseConfig(c *caddy.Controller) (config, error) {
	cfg := defaultConfig()

	for c.Next() {
		args := c.RemainingArgs()
		if len(args) > 0 {
			return cfg, c.Errf("unexpected arguments: %v", args)
		}

		for c.NextBlock() {
			switch c.Val() {
			case "ttl":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return cfg, c.Errf("ttl requires exactly 1 argument")
				}
				val, err := strconv.ParseUint(args[0], 10, 32)
				if err != nil || val == 0 {
					return cfg, c.Errf("invalid ttl %q: must be a positive integer", args[0])
				}
				cfg.ttl = uint32(val)

			case "cache":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return cfg, c.Errf("cache requires exactly 1 argument")
				}
				dur, err := time.ParseDuration(args[0])
				if err != nil {
					return cfg, c.Errf("invalid cache duration %q: %v", args[0], err)
				}
				if dur <= 0 {
					return cfg, c.Errf("cache duration must be positive, got %q", args[0])
				}
				cfg.cacheTTL = dur

			case "fallback":
				args := c.RemainingArgs()
				if len(args) != 1 {
					return cfg, c.Errf("fallback requires exactly 1 argument")
				}
				ip := net.ParseIP(args[0])
				if ip == nil {
					return cfg, c.Errf("invalid fallback IP %q", args[0])
				}
				cfg.fallbackIP = ip.To4()
				if cfg.fallbackIP == nil {
					return cfg, c.Errf("fallback IP %q must be IPv4", args[0])
				}

			case "api":
				args := c.RemainingArgs()
				if len(args) < 2 {
					return cfg, c.Errf("api requires a sub-directive and value")
				}
				if err := parseAPIDirective(&cfg, args); err != nil {
					return cfg, c.Errf("%v", err)
				}

			default:
				return cfg, c.Errf("unknown directive %q", c.Val())
			}
		}
	}

	if cfg.apiListenAddr == "" {
		return cfg, c.Errf("'api listen' is required")
	}

	if cfg.apiToken == "" {
		return cfg, c.Errf("'api token' is required")
	}

	return cfg, nil
}

// parseAPIDirective parses an "api" sub-directive.
func parseAPIDirective(cfg *config, args []string) error {
	switch args[0] {
	case "listen":
		if len(args) != 2 {
			return fmt.Errorf("api listen requires exactly 1 argument")
		}
		cfg.apiListenAddr = args[1]

	case "token":
		if len(args) != 2 {
			return fmt.Errorf("api token requires exactly 1 argument")
		}
		token := args[1]
		// Support environment variable references: {env.VAR_NAME} or $VAR_NAME
		if strings.HasPrefix(token, "{env.") && strings.HasSuffix(token, "}") {
			envVar := token[5 : len(token)-1]
			token = os.Getenv(envVar)
			if token == "" {
				return fmt.Errorf("environment variable %q is not set", envVar)
			}
		} else if strings.HasPrefix(token, "$") {
			envVar := token[1:]
			token = os.Getenv(envVar)
			if token == "" {
				return fmt.Errorf("environment variable %q is not set", envVar)
			}
		}
		cfg.apiToken = token

	case "allow":
		if len(args) < 2 {
			return fmt.Errorf("api allow requires at least 1 CIDR")
		}
		for _, cidr := range args[1:] {
			_, ipNet, err := net.ParseCIDR(cidr)
			if err != nil {
				return fmt.Errorf("invalid CIDR %q: %w", cidr, err)
			}
			cfg.apiAllowedCIDRs = append(cfg.apiAllowedCIDRs, ipNet)
		}

	case "rate-limit":
		if len(args) != 2 {
			return fmt.Errorf("api rate-limit requires exactly 1 argument")
		}
		val, err := strconv.ParseFloat(args[1], 64)
		if err != nil || val <= 0 {
			return fmt.Errorf("invalid rate-limit %q: must be a positive number", args[1])
		}
		cfg.apiRateLimit = val

	case "tls":
		if len(args) != 3 {
			return fmt.Errorf("api tls requires exactly 2 arguments: <cert> <key>")
		}
		cfg.apiTLSCert = args[1]
		cfg.apiTLSKey = args[2]

	case "persist":
		if len(args) != 2 {
			return fmt.Errorf("api persist requires exactly 1 argument")
		}
		cfg.apiPersistPath = args[1]

	default:
		return fmt.Errorf("unknown api sub-directive %q", args[0])
	}
	return nil
}
