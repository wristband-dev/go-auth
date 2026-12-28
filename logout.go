package goauth

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// LogoutConfig is the configuration for the logout flow.
type LogoutConfig struct {
	redirectURL        string
	state              string
	tenantCustomDomain string
	tenantName         string
}

// NewLogoutConfig constructs the LogoutConfig.
func NewLogoutConfig(opts ...LogoutOption) LogoutConfig {
	cfg := LogoutConfig{}
	for _, opt := range opts {
		opt.apply(&cfg)
	}
	return cfg
}

// LogoutOption is an option for the logout flow.
type LogoutOption interface {
	apply(*LogoutConfig)
}

// LogoutOptionFunc is a function that implements the LogoutOption interface.
type LogoutOptionFunc func(*LogoutConfig)

func (f LogoutOptionFunc) apply(config *LogoutConfig) {
	f(config)
}

// WithRedirectURL sets the redirect URL used for the logout flow
func WithRedirectURL(redirectURL string) LogoutOption {
	return LogoutOptionFunc(func(config *LogoutConfig) {
		config.redirectURL = redirectURL
	})
}

// WithState is used to set the state query parameter in the logout
func WithState(state string) LogoutOption {
	return LogoutOptionFunc(func(config *LogoutConfig) {
		config.state = state
	})
}

// WithTenantCustomDomain sets the tenant custom domain.
func WithTenantCustomDomain(tenantDomain string) LogoutOption {
	return LogoutOptionFunc(func(config *LogoutConfig) {
		config.tenantCustomDomain = tenantDomain
	})
}

// WithTenantName sets the tenant name.
func WithTenantName(tenantName string) LogoutOption {
	return LogoutOptionFunc(func(config *LogoutConfig) {
		config.tenantName = tenantName
	})
}

// WithSession sets the TenantName and TenantCustomDomain using the Session's values if the current config's values are empty.
func WithSession(session Session) LogoutOption {
	return LogoutOptionFunc(func(config *LogoutConfig) {
		if config.tenantCustomDomain == "" {
			config.tenantCustomDomain = session.TenantCustomDomain
		}
		if config.tenantName == "" {
			config.tenantName = session.TenantName
		}
	})
}

// LogoutURL builds the logout URL for redirecting to Wristband
func (auth WristbandAuth) LogoutURL(req RequestURI, config LogoutConfig) (string, error) {
	if len(config.state) > 512 {
		return "", fmt.Errorf("the [state] logout config cannot exceed 512 characters")
	}

	params := url.Values{}
	params.Set("client_id", auth.Client.ClientID)

	if config.redirectURL != "" {
		params.Set("redirect_url", config.redirectURL)
	}
	if config.state != "" {
		params.Set("state", config.state)
	}

	host, err := auth.logoutHost(req, config)
	if err != nil {
		if !errors.Is(err, ErrTenantNameNotFound) {
			// Any other failure (for example the tenant custom domain validation call failing)
			// must be surfaced. Falling through here would build a logout URL with an empty
			// host, which browsers resolve relative to the current origin and which therefore
			// 404s against the application instead of reaching Wristband.
			return "", err
		}

		// First try falling back to the logout redirect URL when the tenant cannot be resolved.
		if config.redirectURL != "" {
			return config.redirectURL, nil
		}

		// If app-level authorization requests are enabled, then redirect to the application's own Login Endpoint
		// to start a new app-level authorization flow. That is the login URL without the {tenant_name}
		// subdomain if it contains the placeholder, or the login URL as is otherwise.
		if auth.configResolver.GetApplicationAuthorizationRequestsEnabled() {
			loginURL, loginURLErr := auth.configResolver.GetLoginURL()
			if loginURLErr != nil {
				return "", loginURLErr
			}
			if !strings.Contains(loginURL, TenantNameToken) {
				return loginURL, nil
			}
			return auth.configResolver.GetFallbackLoginURL()
		}

		// Otherwise, fall back to the custom or Wristband-hosted Application-Level Login Page.
		customLogin, customLoginErr := auth.configResolver.GetCustomApplicationLoginPageURL()
		if customLoginErr != nil {
			return "", customLoginErr
		}
		if customLogin != "" {
			return fmt.Sprintf("%s?client_id=%s", customLogin, auth.Client.ClientID), nil
		}
		return fmt.Sprintf("https://%s/login?client_id=%s", auth.configResolver.WristbandApplicationVanityDomain, auth.Client.ClientID), nil
	}

	return fmt.Sprintf("https://%s/api/v1/logout?%s", host, params.Encode()), nil
}

// ErrTenantNameNotFound is returned when no tenant name can be resolved.
var ErrTenantNameNotFound = fmt.Errorf("no tenant name resolvable")

func (auth WristbandAuth) logoutHost(req RequestURI, options LogoutConfig) (string, error) {
	// A tenant custom domain or tenant name that isn't a valid hostname or DNS label is ignored, so resolution falls
	// through to the next option instead of building a logout URL on an arbitrary host.
	if tenantCustomDomain := toSafeDomainName(options.tenantCustomDomain); tenantCustomDomain != "" {
		return tenantCustomDomain, nil
	}
	if tenantName := toSafeTenantName(options.tenantName); tenantName != "" {
		return strings.Join([]string{tenantName, auth.configResolver.WristbandApplicationVanityDomain}, auth.separator()), nil
	}
	// An invalid tenant custom domain is skipped over rather than failing the logout, so
	// resolution falls through to the next domain in the precedence order below.
	customTenantName, err := auth.requestValidCustomTenantName(req)
	if err != nil {
		return "", err
	}
	if customTenantName != "" {
		return customTenantName, nil
	}
	if tenantName, err := auth.RequestTenantName(req); err == nil && tenantName != "" {
		return strings.Join([]string{tenantName, auth.configResolver.WristbandApplicationVanityDomain}, auth.separator()), nil
	}
	return "", ErrTenantNameNotFound
}
