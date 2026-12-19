package goauth

import (
	"net/http"
	"testing"

	"github.com/wristband-dev/go-auth/cookies"
)

func newLoginStateTestAuth(t *testing.T, clientSecret, loginStateSecret string) WristbandAuth {
	t.Helper()
	opts := []AuthConfigOption{
		WithAutoConfigureDisabled("https://app.example.com/auth/login", "https://app.example.com/auth/callback"),
	}
	if loginStateSecret != "" {
		opts = append(opts, WithLoginStateSecret(loginStateSecret))
	}
	auth, err := NewAuthConfig("test-client", clientSecret, "auth.example.com", opts...).WristbandAuth()
	if err != nil {
		t.Fatalf("Failed to create WristbandAuth: %v", err)
	}
	return auth
}

func decryptWith(t *testing.T, encryptor, decryptor WristbandAuth) (string, error) {
	t.Helper()
	const name = "login#abc#1"
	value, err := encryptor.cookieEncryption.EncryptCookieValue(name, "state-json")
	if err != nil {
		t.Fatalf("Failed to encrypt: %v", err)
	}
	req, _ := http.NewRequest(http.MethodGet, "https://app.example.com/auth/callback", nil)
	req.AddCookie(&http.Cookie{Name: name, Value: value})
	return decryptor.cookieEncryption.ReadEncrypted(cookies.StandardRequest(req), name)
}

func TestLoginStateKey_FallsBackToClientSecretAcrossInstances(t *testing.T) {
	// Two instances of the same application, e.g. behind a load balancer or before and after a restart.
	first := newLoginStateTestAuth(t, "client-secret", "")
	second := newLoginStateTestAuth(t, "client-secret", "")

	got, err := decryptWith(t, first, second)
	if err != nil {
		t.Fatalf("Expected another instance to decrypt the login state cookie, got %v", err)
	}
	if got != "state-json" {
		t.Errorf("Expected %q, got %q", "state-json", got)
	}
}

func TestLoginStateKey_UsesLoginStateSecretOverClientSecret(t *testing.T) {
	secret := "a-login-state-secret-at-least-32-chars"
	withSecret := newLoginStateTestAuth(t, "client-secret", secret)
	sameSecretOtherClientSecret := newLoginStateTestAuth(t, "other-client-secret", secret)
	clientSecretOnly := newLoginStateTestAuth(t, "client-secret", "")

	if _, err := decryptWith(t, withSecret, sameSecretOtherClientSecret); err != nil {
		t.Errorf("Expected the same login state secret to decrypt, got %v", err)
	}
	if _, err := decryptWith(t, withSecret, clientSecretOnly); err == nil {
		t.Error("Expected the client secret key not to decrypt a cookie encrypted with the login state secret")
	}
}

func TestLoginStateKey_UsesWholeSecret(t *testing.T) {
	// The secrets share their first 32 characters and only differ after that.
	prefix := "0123456789abcdef0123456789abcdef"
	first := newLoginStateTestAuth(t, "client-secret", prefix+"-first")
	second := newLoginStateTestAuth(t, "client-secret", prefix+"-second")

	if _, err := decryptWith(t, first, second); err == nil {
		t.Error("Expected secrets that differ after 32 characters to produce different keys")
	}
}

func TestDeriveLoginStateKey(t *testing.T) {
	key := deriveLoginStateKey("short")
	if len(key) != 32 {
		t.Errorf("Expected a 32-byte key, got %d bytes", len(key))
	}
	if string(deriveLoginStateKey("short")) != string(key) {
		t.Error("Expected the same secret to always derive the same key")
	}
}

// cookieRequestFor returns a cookie request that carries the given cookie.
func cookieRequestFor(cookie *http.Cookie) cookies.CookieRequest {
	req, _ := http.NewRequest(http.MethodGet, "https://app.example.com/", nil)
	req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	return cookies.StandardRequest(req)
}
