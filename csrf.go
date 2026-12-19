package goauth

import (
	"crypto/subtle"
	"encoding/hex"
	"net/http"

	"github.com/wristband-dev/go-auth/rand"
)

const (
	// DefaultCSRFCookieName is the default name of the cookie that holds the CSRF token.
	DefaultCSRFCookieName = "CSRF-TOKEN"
	// DefaultCSRFHeaderName is the default name of the request header that must carry the CSRF token.
	DefaultCSRFHeaderName = "X-CSRF-TOKEN"
	// DefaultCSRFCookieMaxAge is the default lifetime of the CSRF cookie in seconds. Match it to your session
	// cookie's lifetime.
	DefaultCSRFCookieMaxAge = 3600

	// csrfTokenBytes is the number of random bytes in a CSRF token, which is hex encoded to 64 characters.
	csrfTokenBytes = 32
)

type (
	// csrfConfig is the configuration for CSRF protection. It is nil when CSRF protection is disabled.
	csrfConfig struct {
		cookieName   string
		cookieDomain string
		headerName   string
		cookieMaxAge int
	}

	// CSRFOption customizes CSRF protection. See WithCSRFProtection.
	CSRFOption interface {
		apply(*csrfConfig)
	}

	csrfOptionFunc func(*csrfConfig)
)

func (f csrfOptionFunc) apply(c *csrfConfig) {
	f(c)
}

// WithCSRFProtection enables CSRF protection with the synchronizer token pattern. When enabled:
//
//   - CallbackHandler generates a CSRF token, stores it in the session, and sets it in a cookie that JavaScript can
//     read (CSRF-TOKEN by default).
//   - RequireAuthentication responds with 403 Forbidden unless the request's CSRF header (X-CSRF-TOKEN by default)
//     matches the token in the session, and re-issues the CSRF cookie with a fresh expiration.
//   - LogoutHandler clears the CSRF cookie.
//
// Your frontend must read the CSRF cookie and send its value in the CSRF header with every request to a protected
// endpoint.
func WithCSRFProtection(opts ...CSRFOption) AppOption {
	return appOptionFunc(func(app *WristbandApp) {
		cfg := &csrfConfig{
			cookieName:   DefaultCSRFCookieName,
			headerName:   DefaultCSRFHeaderName,
			cookieMaxAge: DefaultCSRFCookieMaxAge,
		}
		for _, opt := range opts {
			opt.apply(cfg)
		}
		app.csrf = cfg
	})
}

// WithCSRFCookieName sets the name of the CSRF cookie. Defaults to CSRF-TOKEN.
func WithCSRFCookieName(name string) CSRFOption {
	return csrfOptionFunc(func(c *csrfConfig) {
		c.cookieName = name
	})
}

// WithCSRFHeaderName sets the name of the request header that must carry the CSRF token. Defaults to X-CSRF-TOKEN.
func WithCSRFHeaderName(name string) CSRFOption {
	return csrfOptionFunc(func(c *csrfConfig) {
		c.headerName = name
	})
}

// WithCSRFCookieMaxAge sets the lifetime of the CSRF cookie in seconds. Defaults to 3600. Match it to your session
// cookie's lifetime.
func WithCSRFCookieMaxAge(seconds int) CSRFOption {
	return csrfOptionFunc(func(c *csrfConfig) {
		c.cookieMaxAge = seconds
	})
}

// WithCSRFCookieDomain sets the domain of the CSRF cookie, e.g. when your frontend is served from a different
// subdomain than your backend. Defaults to a host-only cookie.
func WithCSRFCookieDomain(domain string) CSRFOption {
	return csrfOptionFunc(func(c *csrfConfig) {
		c.cookieDomain = domain
	})
}

// newCSRFToken returns a new random CSRF token.
func newCSRFToken() string {
	return hex.EncodeToString(rand.GenerateRandomKey(csrfTokenBytes))
}

// csrfTokensMatch compares the session's CSRF token to the header's in constant time, so that the time taken doesn't
// reveal how much of the header value matched.
func csrfTokensMatch(sessionToken, headerToken string) bool {
	return sessionToken != "" && subtle.ConstantTimeCompare([]byte(sessionToken), []byte(headerToken)) == 1
}

// validCSRFRequest reports whether the request carries the session's CSRF token, or CSRF protection is disabled.
func (app WristbandApp) validCSRFRequest(req *http.Request, session *Session) bool {
	if app.csrf == nil {
		return true
	}
	return csrfTokensMatch(session.CSRFToken, req.Header.Get(app.csrf.headerName))
}

// writeCSRFCookie sets the CSRF cookie to the session's CSRF token, when CSRF protection is enabled.
func (app WristbandApp) writeCSRFCookie(res http.ResponseWriter, session *Session) {
	if app.csrf == nil || session.CSRFToken == "" {
		return
	}
	http.SetCookie(res, app.csrfCookie(session.CSRFToken, app.csrf.cookieMaxAge))
}

// clearCSRFCookie clears the CSRF cookie, when CSRF protection is enabled.
func (app WristbandApp) clearCSRFCookie(res http.ResponseWriter) {
	if app.csrf == nil {
		return
	}
	http.SetCookie(res, app.csrfCookie("", -1))
}

func (app WristbandApp) csrfCookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name:   app.csrf.cookieName,
		Value:  value,
		Path:   "/",
		Domain: app.csrf.cookieDomain,
		MaxAge: maxAge,
		// Not HttpOnly, so that the frontend can read the token and send it in the CSRF header.
		HttpOnly: false,
		Secure:   !app.defaultCookieOptions().DangerouslyDisableSecureCookies,
		SameSite: http.SameSiteLaxMode,
	}
}
