package goauth

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func newRefreshTestAuth(t *testing.T, client *http.Client) WristbandAuth {
	t.Helper()
	auth := newAppLevelAuth(t, false, nil, "")
	auth.httpClient = client
	return auth
}

func TestRefreshTokenIfExpired_ValidatesArguments(t *testing.T) {
	auth := newRefreshTestAuth(t, failOnRequestClient(t))
	if _, err := auth.RefreshTokenIfExpired("", 0); err == nil {
		t.Error("Expected an error for an empty refresh token")
	}
	if _, err := auth.RefreshTokenIfExpired("rt", -1); err == nil {
		t.Error("Expected an error for a negative expiresAt")
	}
}

func TestRefreshTokenIfExpired_NotExpired(t *testing.T) {
	auth := newRefreshTestAuth(t, failOnRequestClient(t))
	tokenData, err := auth.RefreshTokenIfExpired("rt", time.Now().Add(time.Minute).UnixMilli())
	if err != nil || tokenData != nil {
		t.Errorf("Expected nil, nil for a valid access token, got %v, %v", tokenData, err)
	}
}

func TestRefreshTokenIfExpired_Expired(t *testing.T) {
	var calls int32
	auth := newRefreshTestAuth(t, tokenEndpointClient(http.StatusOK, `{"access_token":"new-at","id_token":"new-id","refresh_token":"new-rt","expires_in":3600}`, &calls))

	before := time.Now()
	tokenData, err := auth.RefreshTokenIfExpired("rt", before.Add(-time.Second).UnixMilli())
	if err != nil {
		t.Fatalf("RefreshTokenIfExpired returned error: %v", err)
	}
	if tokenData.AccessToken != "new-at" || tokenData.IDToken != "new-id" || tokenData.RefreshToken != "new-rt" {
		t.Errorf("Unexpected tokens: %+v", tokenData)
	}
	// The default 60-second buffer is subtracted once.
	if tokenData.ExpiresIn != 3600-DefaultTokenExpirationBuffer {
		t.Errorf("Expected ExpiresIn %d, got %d", 3600-DefaultTokenExpirationBuffer, tokenData.ExpiresIn)
	}
	wantExpiresAt := before.Add(time.Duration(tokenData.ExpiresIn) * time.Second).UnixMilli()
	if tokenData.ExpiresAt < wantExpiresAt || tokenData.ExpiresAt > wantExpiresAt+5000 {
		t.Errorf("Expected ExpiresAt around %d, got %d", wantExpiresAt, tokenData.ExpiresAt)
	}
	if calls != 1 {
		t.Errorf("Expected 1 token request, got %d", calls)
	}
}

func TestRefreshTokenIfExpired_InvalidRefreshToken(t *testing.T) {
	var calls int32
	auth := newRefreshTestAuth(t, tokenEndpointClient(http.StatusBadRequest, `{"error":"invalid_grant"}`, &calls))

	_, err := auth.RefreshTokenIfExpired("rt", 0)
	var wristbandErr WristbandError
	if !errors.As(err, &wristbandErr) || wristbandErr.Code != "invalid_refresh_token" {
		t.Errorf("Expected an invalid_refresh_token error, got %v", err)
	}
	if calls != 1 {
		t.Errorf("Expected a 4xx not to be retried, got %d requests", calls)
	}
}

func TestRefreshTokenIfExpired_ServerError(t *testing.T) {
	var calls int32
	auth := newRefreshTestAuth(t, tokenEndpointClient(http.StatusBadGateway, `bad gateway`, &calls))

	_, err := auth.RefreshTokenIfExpired("rt", 0)
	var wristbandErr WristbandError
	if !errors.As(err, &wristbandErr) || wristbandErr.Code != "unexpected_error" {
		t.Errorf("Expected an unexpected_error error, got %v", err)
	}
	if calls != MaxAPIRetryAttempts {
		t.Errorf("Expected %d attempts, got %d", MaxAPIRetryAttempts, calls)
	}
}

func runRequireAuthentication(t *testing.T, auth WristbandAuth, session *Session) (*httptest.ResponseRecorder, bool, *mockSessionManager) {
	t.Helper()
	sessionManager := newMockSessionManager()
	sessionManager.sessions["test-session"] = session
	app := auth.NewApp(sessionManager)
	nextCalled := false
	rec := httptest.NewRecorder()
	app.RequireAuthentication(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		nextCalled = true
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/data", nil))
	return rec, nextCalled, sessionManager
}

func TestRequireAuthentication_AppliesBufferOnce(t *testing.T) {
	// ExpiresAt already has the buffer subtracted, so a token that expires in 30 seconds is still valid, even though
	// that is less than the 60-second buffer.
	auth := newRefreshTestAuth(t, failOnRequestClient(t))
	_, nextCalled, _ := runRequireAuthentication(t, auth, &Session{
		AccessToken:  "at",
		RefreshToken: "rt",
		ExpiresAt:    time.Now().Add(30 * time.Second).UnixMilli(),
	})
	if !nextCalled {
		t.Error("Expected the request to continue without a refresh")
	}
}

func TestRequireAuthentication_NoRefreshTokenSkipsRefresh(t *testing.T) {
	auth := newRefreshTestAuth(t, failOnRequestClient(t))
	rec, nextCalled, _ := runRequireAuthentication(t, auth, &Session{
		AccessToken: "at",
		ExpiresAt:   time.Now().Add(-time.Hour).UnixMilli(),
	})
	if !nextCalled || rec.Code != http.StatusOK {
		t.Errorf("Expected the request to continue without a refresh, got %d", rec.Code)
	}
}

func TestRequireAuthentication_RefreshFailureReturns401AndKeepsSession(t *testing.T) {
	var calls int32
	// Tenant subdomains, so the old redirect went to a login URL with a literal {tenant_name} placeholder.
	auth := newAppLevelAuth(t, true, nil, "")
	auth.httpClient = tokenEndpointClient(http.StatusBadRequest, `{"error":"invalid_grant"}`, &calls)

	rec, nextCalled, sessionManager := runRequireAuthentication(t, auth, &Session{
		AccessToken:  "at",
		RefreshToken: "rt",
		ExpiresAt:    time.Now().Add(-time.Hour).UnixMilli(),
	})
	if nextCalled || rec.Code != http.StatusUnauthorized {
		t.Errorf("Expected 401, got %d (next called: %v)", rec.Code, nextCalled)
	}
	if location := rec.Header().Get("Location"); location != "" {
		t.Errorf("Expected no redirect, got %q", location)
	}
	if _, ok := sessionManager.sessions["test-session"]; !ok {
		t.Error("Expected the session to be kept")
	}
}
