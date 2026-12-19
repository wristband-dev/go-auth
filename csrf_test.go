package goauth

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func csrfCookieFrom(rec *httptest.ResponseRecorder, name string) *http.Cookie {
	for _, cookie := range rec.Result().Cookies() {
		if cookie.Name == name {
			return cookie
		}
	}
	return nil
}

func protectedRequest(t *testing.T, app WristbandApp, session *Session, header string) (*httptest.ResponseRecorder, bool) {
	t.Helper()
	app.SessionManager.(*mockSessionManager).sessions["test-session"] = session
	req := httptest.NewRequest(http.MethodPost, "/api/data", nil)
	if header != "" {
		req.Header.Set(DefaultCSRFHeaderName, header)
	}
	rec := httptest.NewRecorder()
	nextCalled := false
	app.RequireAuthentication(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})).ServeHTTP(rec, req)
	return rec, nextCalled
}

func validSession(csrfToken string) *Session {
	return &Session{AccessToken: "at", ExpiresAt: time.Now().Add(time.Hour).UnixMilli(), CSRFToken: csrfToken}
}

func TestCSRF_RequireAuthentication(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	app := auth.NewApp(newMockSessionManager(), WithCSRFProtection())
	token := newCSRFToken()

	tests := []struct {
		name       string
		session    *Session
		header     string
		wantStatus int
	}{
		{"matching header", validSession(token), token, http.StatusOK},
		{"missing header", validSession(token), "", http.StatusForbidden},
		{"wrong header", validSession(token), newCSRFToken(), http.StatusForbidden},
		{"session without a token", validSession(""), "", http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec, nextCalled := protectedRequest(t, app, tt.session, tt.header)
			if rec.Code != tt.wantStatus || nextCalled != (tt.wantStatus == http.StatusOK) {
				t.Errorf("Expected %d, got %d (next called: %v)", tt.wantStatus, rec.Code, nextCalled)
			}
		})
	}
}

func TestCSRF_RequireAuthentication_ReissuesCookie(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	app := auth.NewApp(newMockSessionManager(), WithCSRFProtection(WithCSRFCookieMaxAge(1800)))
	token := newCSRFToken()

	rec, _ := protectedRequest(t, app, validSession(token), token)
	cookie := csrfCookieFrom(rec, DefaultCSRFCookieName)
	if cookie == nil {
		t.Fatal("Expected the CSRF cookie to be re-issued")
	}
	if cookie.Value != token || cookie.MaxAge != 1800 || cookie.HttpOnly || !cookie.Secure || cookie.Path != "/" {
		t.Errorf("Unexpected CSRF cookie: %+v", cookie)
	}
}

func TestCSRF_CustomNames(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	app := auth.NewApp(newMockSessionManager(), WithCSRFProtection(
		WithCSRFHeaderName("X-My-Csrf"),
		WithCSRFCookieName("my-csrf"),
		WithCSRFCookieDomain("example.com"),
	))
	token := newCSRFToken()
	app.SessionManager.(*mockSessionManager).sessions["test-session"] = validSession(token)

	req := httptest.NewRequest(http.MethodPost, "/api/data", nil)
	req.Header.Set("X-My-Csrf", token)
	rec := httptest.NewRecorder()
	app.RequireAuthentication(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {})).ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("Expected the custom header to be accepted, got %d", rec.Code)
	}
	if cookie := csrfCookieFrom(rec, "my-csrf"); cookie == nil || cookie.Domain != "example.com" {
		t.Errorf("Expected the custom CSRF cookie on example.com, got %+v", cookie)
	}
}

func TestCSRF_DisabledByDefault(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	app := auth.NewApp(newMockSessionManager())

	rec, nextCalled := protectedRequest(t, app, validSession(""), "")
	if rec.Code != http.StatusOK || !nextCalled {
		t.Errorf("Expected no CSRF check by default, got %d", rec.Code)
	}
	if csrfCookieFrom(rec, DefaultCSRFCookieName) != nil {
		t.Error("Expected no CSRF cookie by default")
	}
}

func TestCSRF_CallbackCreatesToken(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	auth.httpClient = &http.Client{Transport: RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"access_token":"at","refresh_token":"rt","expires_in":3600}`
		if strings.Contains(req.URL.Path, "userinfo") {
			body = `{"sub":"user-1","tnt_id":"tenant-1"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})}
	sessionManager := newMockSessionManager()
	app := auth.NewApp(sessionManager, WithCSRFProtection())
	cookie, state := startTestLogin(t, auth, testLoginURL)
	rec := httptest.NewRecorder()

	app.CallbackHandler().ServeHTTP(rec, callbackRequest(testCallbackURL+"&code=c&state="+state, cookie))

	session := sessionManager.sessions["test-session"]
	if session == nil || len(session.CSRFToken) != 64 {
		t.Fatalf("Expected a 64-character CSRF token in the session, got %+v", session)
	}
	csrfCookie := csrfCookieFrom(rec, DefaultCSRFCookieName)
	if csrfCookie == nil || csrfCookie.Value != session.CSRFToken || csrfCookie.HttpOnly {
		t.Errorf("Expected a readable CSRF cookie with the session's token, got %+v", csrfCookie)
	}
}

func TestCSRF_LogoutClearsCookie(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	sessionManager := newMockSessionManager()
	sessionManager.sessions["test-session"] = &Session{TenantName: "acme"}
	app := auth.NewApp(sessionManager, WithCSRFProtection())
	rec := httptest.NewRecorder()

	app.LogoutHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "https://"+appLevelRootDomain+"/api/auth/logout", nil))

	if cookie := csrfCookieFrom(rec, DefaultCSRFCookieName); cookie == nil || cookie.MaxAge >= 0 {
		t.Errorf("Expected the CSRF cookie to be cleared, got %+v", cookie)
	}
}

func TestCSRFTokensMatch(t *testing.T) {
	if csrfTokensMatch("", "") {
		t.Error("Expected an empty session token never to match")
	}
	if !csrfTokensMatch("abc", "abc") || csrfTokensMatch("abc", "abd") || csrfTokensMatch("abc", "ab") {
		t.Error("Unexpected comparison result")
	}
}
