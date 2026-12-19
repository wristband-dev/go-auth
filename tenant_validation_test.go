package goauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestToSafeTenantName(t *testing.T) {
	valid := []string{"acme", "a", "A1", "acme-corp", "0acme", strings.Repeat("a", 63)}
	for _, name := range valid {
		if got := toSafeTenantName(name); got != name {
			t.Errorf("toSafeTenantName(%q) = %q, want it unchanged", name, got)
		}
	}

	invalid := []string{
		"",
		"evil.com#",
		"evil.com",
		"acme.",
		"-acme",
		"acme-",
		"ac me",
		"ac_me",
		"acme\n",
		"acme/",
		"acme:443",
		"user@acme",
		"\u212a",                // Kelvin sign, which (?i) would let match [a-z]
		strings.Repeat("a", 64), // longer than a DNS label
	}
	for _, name := range invalid {
		if got := toSafeTenantName(name); got != "" {
			t.Errorf("toSafeTenantName(%q) = %q, want empty", name, got)
		}
	}
}

func TestToSafeDomainName(t *testing.T) {
	valid := []string{"auth.acme.com", "a.b", "login.Acme-Corp.io", strings.Repeat("a", 63) + ".com"}
	for _, domain := range valid {
		if got := toSafeDomainName(domain); got != domain {
			t.Errorf("toSafeDomainName(%q) = %q, want it unchanged", domain, got)
		}
	}

	invalid := []string{
		"",
		"acme",
		"acme.com.",
		".acme.com",
		"acme..com",
		"acme.com:443",
		"user@acme.com",
		"acme.com/path",
		"acme.com#",
		"evil.com#.acme.com",
		"acme.com\n",
		"-acme.com",
		strings.Repeat("a", 64) + ".com",
	}
	for _, domain := range invalid {
		if got := toSafeDomainName(domain); got != "" {
			t.Errorf("toSafeDomainName(%q) = %q, want empty", domain, got)
		}
	}
}

// failOnRequestClient returns an HTTP client that fails the test if any request is made.
func failOnRequestClient(t *testing.T) *http.Client {
	t.Helper()
	return &http.Client{Transport: RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		t.Errorf("Unexpected request to %s", req.URL)
		return nil, errors.New("unexpected request")
	})}
}

func assertNoEvilHost(t *testing.T, rawURL string) {
	t.Helper()
	parsed, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("Failed to parse URL %q: %v", rawURL, err)
	}
	if strings.Contains(parsed.Host, "evil") {
		t.Errorf("Expected the URL to stay off evil.com, got host %q in %q", parsed.Host, rawURL)
	}
}

func TestHandleLogin_IgnoresInvalidTenantNameQueryParam(t *testing.T) {
	for _, appLevel := range []bool{true, false} {
		auth := newAppLevelAuth(t, false, &appLevel, "")
		req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/login?tenant_name=evil.com%23", nil)
		rec := httptest.NewRecorder()

		loginURL, err := auth.HandleLogin(auth.NewStandardHttpContext(rec, req), NewLoginOptions())
		if err != nil {
			t.Fatalf("appLevel=%v: HandleLogin returned error: %v", appLevel, err)
		}
		assertNoEvilHost(t, loginURL)

		parsed, _ := url.Parse(loginURL)
		if parsed.Host != appLevelVanityDomain {
			t.Errorf("appLevel=%v: expected the app-level host %q, got %q", appLevel, appLevelVanityDomain, parsed.Host)
		}
	}
}

func TestHandleLogin_IgnoresInvalidTenantSubdomain(t *testing.T) {
	auth := newAppLevelAuth(t, true, nil, "")
	req := httptest.NewRequest(http.MethodGet, "https://ac_me."+appLevelRootDomain+"/api/auth/login", nil)
	rec := httptest.NewRecorder()

	loginURL, err := auth.HandleLogin(auth.NewStandardHttpContext(rec, req), NewLoginOptions())
	if err != nil {
		t.Fatalf("HandleLogin returned error: %v", err)
	}
	parsed, _ := url.Parse(loginURL)
	if parsed.Host != appLevelVanityDomain {
		t.Errorf("Expected an invalid subdomain to be treated as no tenant (host %q), got %q", appLevelVanityDomain, parsed.Host)
	}
}

func TestHandleLogin_IgnoresInvalidDefaults(t *testing.T) {
	appLevel := false
	auth := newAppLevelAuth(t, false, &appLevel, "")
	req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/login", nil)
	rec := httptest.NewRecorder()

	loginURL, err := auth.HandleLogin(auth.NewStandardHttpContext(rec, req), NewLoginOptions(
		WithDefaultTenantCustomDomain("evil.com/#"),
		WithDefaultTenantName("evil.com#"),
	))
	if err != nil {
		t.Fatalf("HandleLogin returned error: %v", err)
	}
	assertNoEvilHost(t, loginURL)
	if !strings.HasPrefix(loginURL, "https://"+appLevelVanityDomain+"/login?") {
		t.Errorf("Expected the Tenant Discovery Page, got %q", loginURL)
	}
}

func TestHandleLogin_InvalidTenantCustomDomainSkipsValidationAPI(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	auth.Client.httpClient = failOnRequestClient(t)
	req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/login?tenant_custom_domain=evil.com%2F%23&tenant_name=acme", nil)
	rec := httptest.NewRecorder()

	loginURL, err := auth.HandleLogin(auth.NewStandardHttpContext(rec, req), NewLoginOptions())
	if err != nil {
		t.Fatalf("HandleLogin returned error: %v", err)
	}
	parsed, _ := url.Parse(loginURL)
	if parsed.Host != "acme-"+appLevelVanityDomain {
		t.Errorf("Expected to fall through to the tenant name, got host %q", parsed.Host)
	}
}

func TestLogoutURL_IgnoresInvalidTenantNameAndCustomDomain(t *testing.T) {
	appLevel := false
	auth := newAppLevelAuth(t, false, &appLevel, "")
	auth.Client.httpClient = failOnRequestClient(t)

	tests := []struct {
		name   string
		target string
		config LogoutConfig
	}{
		{"query param", "/api/auth/logout?tenant_name=evil.com%23", NewLogoutConfig()},
		{"custom domain query param", "/api/auth/logout?tenant_custom_domain=evil.com%2F%23", NewLogoutConfig()},
		{"config tenant name", "/api/auth/logout", NewLogoutConfig(WithTenantName("evil.com#"))},
		{"config custom domain", "/api/auth/logout", NewLogoutConfig(WithTenantCustomDomain("evil.com/#"))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+tt.target, nil)
			logoutURL, err := auth.LogoutURL(auth.NewStandardHttpContext(httptest.NewRecorder(), req), tt.config)
			if err != nil {
				t.Fatalf("LogoutURL returned error: %v", err)
			}
			assertNoEvilHost(t, logoutURL)
			want := "https://" + appLevelVanityDomain + "/login?client_id=test-client"
			if logoutURL != want {
				t.Errorf("Expected the Tenant Discovery Page %q, got %q", want, logoutURL)
			}
		})
	}
}

func TestLogoutURL_InvalidConfigFallsThroughToRequestTenant(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/logout?tenant_name=acme", nil)

	logoutURL, err := auth.LogoutURL(auth.NewStandardHttpContext(httptest.NewRecorder(), req), NewLogoutConfig(WithTenantName("evil.com#")))
	if err != nil {
		t.Fatalf("LogoutURL returned error: %v", err)
	}
	if !strings.HasPrefix(logoutURL, "https://acme-"+appLevelVanityDomain+"/api/v1/logout?") {
		t.Errorf("Expected the tenant from the request, got %q", logoutURL)
	}
}

func TestCallback_InvalidTenantNameIsMissingTenantName(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	req := httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/callback?code=c&state=s&tenant_name=evil.com%23", nil)

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(), req))
	var wristbandErr WristbandError
	if !errors.As(err, &wristbandErr) || wristbandErr.Code != "missing_tenant_name" {
		t.Errorf("Expected a missing_tenant_name error, got %v", err)
	}
}
