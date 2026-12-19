package goauth

import (
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// startTestLogin runs HandleLogin against the given URL and returns the login state cookie and its state value.
func startTestLogin(t *testing.T, auth WristbandAuth, loginURL string) (*http.Cookie, string) {
	t.Helper()
	rec := httptest.NewRecorder()
	authorizeURL, err := auth.HandleLogin(auth.NewStandardHttpContext(rec, httptest.NewRequest(http.MethodGet, loginURL, nil)), NewLoginOptions())
	if err != nil {
		t.Fatalf("HandleLogin returned error: %v", err)
	}
	parsed, err := url.Parse(authorizeURL)
	if err != nil {
		t.Fatalf("Failed to parse authorize URL: %v", err)
	}
	cookies := loginStateSetCookies(t, rec)
	if len(cookies) != 1 {
		t.Fatalf("Expected 1 login state cookie, got %d", len(cookies))
	}
	return cookies[0], parsed.Query().Get("state")
}

// tokenEndpointClient returns an HTTP client whose token endpoint responds with the given status and body, and
// counts the token requests.
func tokenEndpointClient(status int, body string, calls *int32) *http.Client {
	return &http.Client{Transport: RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		atomic.AddInt32(calls, 1)
		return &http.Response{
			StatusCode: status,
			Body:       io.NopCloser(strings.NewReader(body)),
			Header:     http.Header{"Content-Type": []string{"application/json"}},
			Request:    req,
		}, nil
	})}
}

func callbackRequest(rawURL string, cookies ...*http.Cookie) *http.Request {
	req := httptest.NewRequest(http.MethodGet, rawURL, nil)
	for _, cookie := range cookies {
		req.AddCookie(&http.Cookie{Name: cookie.Name, Value: cookie.Value})
	}
	return req
}

func requireRedirectReason(t *testing.T, err error, wantReason, wantURL string) {
	t.Helper()
	redirectErr, ok := IsRedirectError(err)
	if !ok {
		t.Fatalf("Expected a RedirectError with reason %q, got %v", wantReason, err)
	}
	if redirectErr.Reason != wantReason {
		t.Errorf("Expected reason %q, got %q", wantReason, redirectErr.Reason)
	}
	if redirectErr.URL != wantURL {
		t.Errorf("Expected redirect URL %q, got %q", wantURL, redirectErr.URL)
	}
}

const (
	testLoginURL       = "https://" + appLevelRootDomain + "/api/auth/login?tenant_name=acme"
	testCallbackURL    = "https://" + appLevelRootDomain + "/api/auth/callback?tenant_name=acme"
	testTenantLoginURL = "https://" + appLevelRootDomain + "/api/auth/login?tenant_name=acme"
)

func TestHandleCallback_MissingLoginState(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	ctx := auth.NewStandardHttpContext(httptest.NewRecorder(), callbackRequest(testCallbackURL+"&code=c&state=unknown"))

	_, err := auth.HandleCallback(ctx)
	requireRedirectReason(t, err, RedirectReasonMissingLoginState, testTenantLoginURL)
}

func TestHandleCallback_InvalidLoginState(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	cookie, state := startTestLogin(t, auth, testLoginURL)
	cookie.Value = "tampered" + cookie.Value
	rec := httptest.NewRecorder()

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(rec, callbackRequest(testCallbackURL+"&code=c&state="+state, cookie)))
	requireRedirectReason(t, err, RedirectReasonInvalidLoginState, testTenantLoginURL)

	cleared := loginStateSetCookies(t, rec)
	if len(cleared) != 1 || cleared[0].Name != cookie.Name || cleared[0].MaxAge >= 0 {
		t.Errorf("Expected the invalid login state cookie to be cleared, got %v", cleared)
	}
}

func TestHandleCallback_LoginRequired(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	cookie, state := startTestLogin(t, auth, testLoginURL)

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(),
		callbackRequest(testCallbackURL+"&error=LOGIN_REQUIRED&error_description=x&state="+state, cookie)))
	requireRedirectReason(t, err, RedirectReasonLoginRequired, testTenantLoginURL)
}

func TestHandleCallback_ErrorIgnoredWithoutValidLoginState(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(),
		callbackRequest(testCallbackURL+"&error=access_denied&state=unknown")))
	requireRedirectReason(t, err, RedirectReasonMissingLoginState, testTenantLoginURL)
}

func TestHandleCallback_OtherWristbandError(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	cookie, state := startTestLogin(t, auth, testLoginURL)

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(),
		callbackRequest(testCallbackURL+"&error=access_denied&error_description=denied&state="+state, cookie)))
	var wristbandErr WristbandError
	if !errors.As(err, &wristbandErr) || wristbandErr.Code != "access_denied" || wristbandErr.Message != "denied" {
		t.Errorf("Expected access_denied: denied, got %v", err)
	}
}

func TestHandleCallback_InvalidGrant(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	var calls int32
	auth.httpClient = tokenEndpointClient(http.StatusBadRequest, `{"error":"invalid_grant","error_description":"expired"}`, &calls)
	cookie, state := startTestLogin(t, auth, testLoginURL)

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(),
		callbackRequest(testCallbackURL+"&code=reused&state="+state, cookie)))
	requireRedirectReason(t, err, RedirectReasonInvalidGrant, testTenantLoginURL)
	if calls != 1 {
		t.Errorf("Expected 1 token request, got %d", calls)
	}
}

func TestHandleCallback_TokenServerErrorIsNotRedirect(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	var calls int32
	auth.httpClient = tokenEndpointClient(http.StatusBadGateway, `bad gateway`, &calls)
	cookie, state := startTestLogin(t, auth, testLoginURL)

	_, err := auth.HandleCallback(auth.NewStandardHttpContext(httptest.NewRecorder(),
		callbackRequest(testCallbackURL+"&code=c&state="+state, cookie)))
	if err == nil {
		t.Fatal("Expected an error")
	}
	if _, ok := IsRedirectError(err); ok {
		t.Errorf("Expected a 5xx token response not to restart the login, got %v", err)
	}
}

func TestIsInvalidGrantError(t *testing.T) {
	tests := []struct {
		err  error
		want bool
	}{
		{&APIError{StatusCode: 400, Body: `{"error":"invalid_grant"}`}, true},
		{&APIError{StatusCode: 401, Body: `{"error":"invalid_grant"}`}, true},
		{&APIError{StatusCode: 400, Body: `{"error":"invalid_request"}`}, false},
		{&APIError{StatusCode: 500, Body: `{"error":"invalid_grant"}`}, false},
		{&APIError{StatusCode: 400, Body: `not json`}, false},
		{errors.New("network"), false},
	}
	for _, tt := range tests {
		if got := isInvalidGrantError(tt.err); got != tt.want {
			t.Errorf("isInvalidGrantError(%v) = %v, want %v", tt.err, got, tt.want)
		}
	}
}

func TestHandleCallback_ClearsOnlyMatchingLoginStateCookie(t *testing.T) {
	// Tenant subdomains with app-level authorization requests, so the cookies live on the root domain.
	auth := newAppLevelAuth(t, true, nil, "")
	firstCookie, firstState := startTestLogin(t, auth, "https://devs4you."+appLevelRootDomain+"/api/auth/login")
	secondCookie, _ := startTestLogin(t, auth, "https://devs4you."+appLevelRootDomain+"/api/auth/login")
	rec := httptest.NewRecorder()
	var calls int32
	auth.httpClient = tokenEndpointClient(http.StatusBadRequest, `{"error":"invalid_grant"}`, &calls)

	_, _ = auth.HandleCallback(auth.NewStandardHttpContext(rec,
		callbackRequest("https://devs4you."+appLevelRootDomain+"/api/auth/callback?code=c&state="+firstState, firstCookie, secondCookie)))

	cleared := loginStateSetCookies(t, rec)
	if len(cleared) != 1 {
		t.Fatalf("Expected exactly 1 login state cookie to be cleared, got %d", len(cleared))
	}
	if cleared[0].Name != firstCookie.Name || cleared[0].MaxAge >= 0 || cleared[0].Domain != appLevelRootDomain {
		t.Errorf("Expected %q to be cleared on the root domain, got %+v", firstCookie.Name, cleared[0])
	}
	if cleared[0].Name == secondCookie.Name {
		t.Error("The other tab's login state cookie should be kept")
	}
}

func TestCallbackHandler_RedirectsWithoutClearingOtherLogins(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	app := auth.NewApp(newMockSessionManager())
	otherCookie, _ := startTestLogin(t, auth, testLoginURL)
	rec := httptest.NewRecorder()

	app.CallbackHandler().ServeHTTP(rec, callbackRequest(testCallbackURL+"&code=c&state=unknown", otherCookie))

	if rec.Code != http.StatusSeeOther || rec.Header().Get("Location") != testTenantLoginURL {
		t.Errorf("Expected a 303 to %q, got %d %q", testTenantLoginURL, rec.Code, rec.Header().Get("Location"))
	}
	if cleared := loginStateSetCookies(t, rec); len(cleared) != 0 {
		t.Errorf("Expected no login state cookies to be cleared, got %v", cleared)
	}
}

func TestCallbackHandler_StoresOnlyIDsAndTokensWithCustomData(t *testing.T) {
	auth := newAppLevelAuth(t, false, nil, "")
	auth.httpClient = &http.Client{Transport: RoundTripperFunc(func(req *http.Request) (*http.Response, error) {
		body := `{"access_token":"at","refresh_token":"rt","expires_in":3600}`
		if strings.Contains(req.URL.Path, "userinfo") {
			body = `{"sub":"user-1","tnt_id":"tenant-1","email":"user@example.com","name":"User One"}`
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(body)), Header: http.Header{}, Request: req}, nil
	})}
	sessionManager := newMockSessionManager()
	app := auth.NewApp(sessionManager)
	cookie, state := startTestLogin(t, auth, testLoginURL)
	rec := httptest.NewRecorder()

	app.CallbackHandler(WithSessionCustomData(func(ctx CallbackContext) map[string]any {
		return map[string]any{"email": ctx.UserInfo.Email}
	})).ServeHTTP(rec, callbackRequest(testCallbackURL+"&code=c&state="+state, cookie))

	if rec.Code != http.StatusFound {
		t.Fatalf("Expected 302, got %d: %s", rec.Code, rec.Body.String())
	}
	session := sessionManager.sessions["test-session"]
	if session == nil {
		t.Fatal("Expected a session to be stored")
	}
	if session.UserId != "user-1" || session.AccessToken != "at" {
		t.Errorf("Expected user-1 with its access token, got %+v", session)
	}
	if session.CustomData["email"] != "user@example.com" {
		t.Errorf("Expected the email in CustomData, got %v", session.CustomData)
	}
}
