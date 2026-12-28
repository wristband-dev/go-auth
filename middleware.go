package goauth

import (
	"context"
	"net/http"
)

type wristbandAuthContextKey struct{}

// WithSessionContext adds the session to the context.
func WithSessionContext(ctx context.Context, session *Session) context.Context {
	return context.WithValue(ctx, wristbandAuthContextKey{}, session)
}

// SessionFromContext retrieves the session from the context.
func SessionFromContext(ctx context.Context) (Session, bool) {
	session, ok := ctx.Value(wristbandAuthContextKey{}).(*Session)
	if !ok {
		return Session{}, false
	}
	return *session, true
}

// Middlewares is a list of http handler middlewares.
type Middlewares []func(next http.Handler) http.Handler

// Apply returns an http.Handler with all the middlewares applied.
func (m Middlewares) Apply(next http.Handler) http.Handler {
	for _, middleware := range m {
		next = middleware(next)
	}
	return next
}

// RequireAuthentication middleware that checks if the user is authenticated and sets the session in the context
// and refreshes the access token if it's expired.
//
// It responds with 401 Unauthorized when there is no session, or when the access token has expired and can't be
// refreshed. With CSRF protection enabled (see WithCSRFProtection), it responds with 403 Forbidden when the request's
// CSRF header doesn't match the session's CSRF token. The session is left in place in that case, so the client can decide to send the user to login. When
// the session has no refresh token (the offline_access scope wasn't requested), the access token isn't refreshed.
func (app WristbandApp) RequireAuthentication(next http.Handler) http.Handler {
	return http.HandlerFunc(func(res http.ResponseWriter, req *http.Request) {
		// Get session from session manager
		session, err := app.SessionManager.GetSession(req)
		if err != nil {
			res.WriteHeader(http.StatusUnauthorized)
			return
		}
		if !app.validCSRFRequest(req, session) {
			res.WriteHeader(http.StatusForbidden)
			return
		}

		// Refresh the access token if it has expired. Session.ExpiresAt already has the token expiration buffer
		// subtracted, so it's compared to the current time as is.
		if session.RefreshToken != "" {
			tokenData, err := app.RefreshTokenIfExpired(session.RefreshToken, session.ExpiresAt)
			if err != nil {
				res.WriteHeader(http.StatusUnauthorized)
				return
			}
			if tokenData != nil {
				session.AccessToken = tokenData.AccessToken
				session.ExpiresAt = tokenData.ExpiresAt
				if tokenData.RefreshToken != "" {
					session.RefreshToken = tokenData.RefreshToken
				}
			}
		}
		req = req.WithContext(WithSessionContext(req.Context(), session))

		// Store the session on every authenticated request, both to save refreshed tokens and so that its cookie
		// is re-issued with a fresh expiration (rolling session expiration).
		if err := app.SessionManager.StoreSession(res, req, session); err != nil {
			http.Error(res, "Failed to update session", http.StatusInternalServerError)
			return
		}
		app.writeCSRFCookie(res, session)

		next.ServeHTTP(res, req)
	})
}

// CacheControlMiddleware sets headers to prevent caching of responses.
func CacheControlMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Avoid caching.
		w.Header().Set("Cache-Control", "no-cache, no-store")
		w.Header().Set("Pragma", "no-cache")

		next.ServeHTTP(w, r)
	})
}
