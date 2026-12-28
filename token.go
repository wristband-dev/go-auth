package goauth

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	// GrantTypeCode defines the grant_type `authorization_code` used for the Token Request in the Authorization Code Flow
	GrantTypeCode GrantType = "authorization_code"

	// GrantTypeRefreshToken defines the grant_type `refresh_token` used for the Token Request in the Refresh Token Flow
	GrantTypeRefreshToken GrantType = "refresh_token"

	// GrantTypeClientCredentials defines the grant_type `client_credentials` used for the Token Request in the Client Credentials Token Flow
	GrantTypeClientCredentials GrantType = "client_credentials"
)

type (
	// GrantType represents the type of OAuth grant being used
	GrantType string

	// TokenResponse represents the OAuth token response from Wristband
	TokenResponse struct {
		AccessToken  string `json:"access_token"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
		IDToken      string `json:"id_token"`
		ExpiresIn    int    `json:"expires_in"`
	}

	// TokenRequest represents a request to obtain an OAuth token.
	TokenRequest struct {
		// GrantType is required.
		GrantType GrantType `json:"grant_type"`
		Client    ConfidentialClient

		// ---- Common request fields ----
		// Scopes are the requested scopes for the token.
		Scopes []string `json:"scopes"`
		// Endpoint is the token endpoint URL where the request should be sent.
		Endpoint string `json:"tokenEndpoint"`

		// ---- GrantTypeCode specific request fields ----

		// Code is required only for GrantTypeCode.
		Code string `json:"code"`
		// CodeVerifier is required only for GrantTypeCode with PKCE.
		// PKCE is used when code_challenge was specified in the original authorization request.
		CodeVerifier string `json:"code_verifier"`
		// RedirectURI should only be present for GrantTypeCode and if a redirect URI was provided in the original authorization request.
		RedirectURI string `json:"redirect_uri"`

		// ---- GrantTypeRefreshToken specific request fields ----

		// RefreshToken is the refresh token returned previously that can be used to obtain a new access token.
		// Required when using GrantTypeRefreshToken.
		// Refresh tokens are returned by a GrantTypeCode token request with offline_access scope set
		RefreshToken string `json:"refresh_token"`
	}

	// TokenRequestConfig holds common configuration for token requests.
	TokenRequestConfig struct {
		Client ConfidentialClient
		// Scopes are the requested scopes for the token.
		Scopes []string `json:"scopes"`
		// Endpoint is the token endpoint URL where the request should be sent.
		Endpoint string `json:"tokenEndpoint"`
	}

	// TokenRequestOption is a function that modifies a TokenRequest
	TokenRequestOption func(*TokenRequest)
)

// NewTokenRequest creates a new TokenRequest with the provided configuration and options.
func NewTokenRequest(cfg TokenRequestConfig, opts ...TokenRequestOption) TokenRequest {
	req := TokenRequest{
		Client:   cfg.Client,
		Scopes:   cfg.Scopes,
		Endpoint: cfg.Endpoint,
	}

	for _, opt := range opts {
		opt(&req)
	}

	return req
}

// WithRefreshToken returns a TokenRequestOption that sets the grant type to GrantTypeRefreshToken and sets the refresh token.
func WithRefreshToken(refreshToken string) TokenRequestOption {
	return func(req *TokenRequest) {
		req.GrantType = GrantTypeRefreshToken
		req.RefreshToken = refreshToken
	}
}

// WithAuthCode returns a TokenRequestOption for GrantTypeCode requests.
func WithAuthCode(code, codeVerifier, redirectURI string) TokenRequestOption {
	return func(req *TokenRequest) {
		req.GrantType = GrantTypeCode
		req.Code = code
		req.CodeVerifier = codeVerifier
		req.RedirectURI = redirectURI
	}
}

// NewClientCredentialsTokenRequest creates a TokenRequest for the client credentials grant type.
func NewClientCredentialsTokenRequest(client ConfidentialClient, endpoint string) TokenRequest {
	return NewTokenRequest(TokenRequestConfig{
		Client:   client,
		Endpoint: endpoint,
	}, func(req *TokenRequest) {
		req.GrantType = GrantTypeClientCredentials
	})
}

// Validate checks if the TokenRequest is valid based on the grant type and required fields.
func (req TokenRequest) Validate() error {
	if req.GrantType == GrantTypeRefreshToken {
		if req.RefreshToken == "" {
			return fmt.Errorf("refresh_token is required for refresh_token grant_type")
		}
	} else if req.RefreshToken != "" {
		return fmt.Errorf("refresh token is only supported for refresh_token grant_type")
	}

	if req.GrantType != GrantTypeCode {
		if len(req.Code) > 0 {
			return fmt.Errorf("code is only supported for authorization_code grant_type")
		}
	}
	if req.GrantType == GrantTypeClientCredentials {
		if len(req.Scopes) > 0 {
			return fmt.Errorf("scopes are not supported for client_credentials grant_type")
		}
	}

	if req.Endpoint == "" {
		return fmt.Errorf("token endpoint is required")
	}

	return nil
}

func (req TokenRequest) newHTTPRequest() (*http.Request, error) {
	data := url.Values{}
	data.Set("grant_type", string(req.GrantType))
	switch req.GrantType {
	case GrantTypeCode:
		data.Set("code", req.Code)
		data.Set("redirect_uri", req.RedirectURI)
		if req.CodeVerifier != "" {
			data.Set("code_verifier", req.CodeVerifier)
		}
	case GrantTypeRefreshToken:
		data.Set("refresh_token", req.RefreshToken)
	case GrantTypeClientCredentials:
		// No additional fields needed for client_credentials
	default:
		return nil, fmt.Errorf("invalid grant_type %s", req.GrantType)
	}
	if len(req.Scopes) > 0 {
		data.Set("scope", strings.Join(req.Scopes, " "))
	}
	httpReq, err := http.NewRequest(http.MethodPost, req.Endpoint, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, err
	}
	req.Client.SetRequestAuth(httpReq)
	httpReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return httpReq, nil
}

// Do sends the TokenRequest and returns the TokenResponse.
//
// Transient failures (5xx responses and network errors) are retried automatically with
// exponential backoff. See withRetry.
func (req TokenRequest) Do(httpClient *http.Client) (TokenResponse, error) {
	// Validate the request before sending
	if err := req.Validate(); err != nil {
		return TokenResponse{}, err
	}

	// Use default HTTP client if none provided
	if httpClient == nil {
		httpClient = req.Client.httpClient
	}

	return withRetry(func() (TokenResponse, error) {
		// Create the HTTP request
		httpReq, err := req.newHTTPRequest()
		if err != nil {
			return TokenResponse{}, err
		}

		// Send the request
		resp, err := httpClient.Do(httpReq)
		if err != nil {
			return TokenResponse{}, err
		}
		defer resp.Body.Close()

		// Read the response body
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return TokenResponse{}, err
		}

		// Check for successful response
		if resp.StatusCode != http.StatusOK {
			return TokenResponse{}, &APIError{
				Operation:  "token request",
				StatusCode: resp.StatusCode,
				Body:       string(body),
			}
		}

		// Parse the token response
		var tokenResponse TokenResponse
		if err := json.Unmarshal(body, &tokenResponse); err != nil {
			return TokenResponse{}, err
		}

		return tokenResponse, nil
	})
}

// RefreshAccessToken refreshes an access token using a refresh token.
func (auth WristbandAuth) RefreshAccessToken(refreshToken string, scopes ...string) (TokenResponse, error) {
	req := NewTokenRequest(TokenRequestConfig{
		Client:   auth.Client,
		Endpoint: auth.tokenURL,
		Scopes:   scopes,
	}, WithRefreshToken(refreshToken))
	return req.Do(auth.httpClient)
}

// TokenData holds the tokens returned by RefreshTokenIfExpired.
type TokenData struct {
	// AccessToken is the new access token.
	AccessToken string
	// IDToken is the new ID token.
	IDToken string
	// RefreshToken is the refresh token returned by Wristband. It is empty when the refresh token wasn't rotated, in
	// which case the current refresh token is still valid.
	RefreshToken string
	// ExpiresAt is when the access token expires, in milliseconds since the Unix epoch, with the
	// TokenExpirationBuffer already subtracted.
	ExpiresAt int64
	// ExpiresIn is the access token lifetime in seconds, with the TokenExpirationBuffer already subtracted.
	ExpiresIn int
}

// RefreshTokenIfExpired refreshes the access token when it has expired, i.e. when the current time has reached
// expiresAt. It returns nil when the access token is still valid. expiresAt is in milliseconds since the Unix epoch,
// as stored in Session.ExpiresAt, which already accounts for the TokenExpirationBuffer.
//
// Transient failures are retried, like other Wristband API calls. An invalid or expired refresh token returns a
// WristbandError with the invalid_refresh_token code, and any other failure one with the unexpected_error code.
func (auth WristbandAuth) RefreshTokenIfExpired(refreshToken string, expiresAt int64) (*TokenData, error) {
	if refreshToken == "" {
		return nil, errors.New("refresh token must be a valid string")
	}
	if expiresAt < 0 {
		return nil, errors.New("the expiresAt field must be an integer greater than or equal to 0")
	}

	// Nothing to do if the access token is still valid.
	if time.Now().UnixMilli() < expiresAt {
		return nil, nil
	}

	tokenResponse, err := auth.RefreshAccessToken(refreshToken)
	if err != nil {
		if apiErr, ok := IsAPIError(err); ok && apiErr.StatusCode >= 400 && apiErr.StatusCode < 500 {
			return nil, NewWristbandError("invalid_refresh_token", "Invalid Refresh Token")
		}
		return nil, NewWristbandError("unexpected_error", fmt.Sprintf("Unexpected Error: %v", err))
	}

	expiresIn := tokenResponse.ExpiresIn - auth.configResolver.GetTokenExpirationBuffer()
	if expiresIn < 0 {
		expiresIn = 0
	}
	return &TokenData{
		AccessToken:  tokenResponse.AccessToken,
		IDToken:      tokenResponse.IDToken,
		RefreshToken: tokenResponse.RefreshToken,
		ExpiresAt:    time.Now().Add(time.Duration(expiresIn) * time.Second).UnixMilli(),
		ExpiresIn:    expiresIn,
	}, nil
}

const (
	// RefreshTokenType is the type of token for refresh tokens.
	RefreshTokenType = "refresh_token"
)

// RevokeToken revokes a token (access or refresh).
//
// Transient failures (5xx responses and network errors) are retried automatically with
// exponential backoff. See withRetry.
func (auth WristbandAuth) RevokeToken(token, tokenType string) error {
	revokeEndpoint := fmt.Sprintf("https://%s", auth.RevokeEndpoint())

	data := url.Values{}
	data.Set("token", token)
	data.Set("token_type_hint", tokenType)

	_, err := withRetry(func() (struct{}, error) {
		req, err := http.NewRequest(http.MethodPost, revokeEndpoint, strings.NewReader(data.Encode()))
		if err != nil {
			return struct{}{}, err
		}
		auth.Client.SetRequestAuth(req)
		req.Header.Add("Content-Type", "application/x-www-form-urlencoded")

		resp, err := auth.httpClient.Do(req)
		if err != nil {
			return struct{}{}, err
		}
		defer resp.Body.Close()

		if resp.StatusCode != http.StatusOK {
			body, _ := io.ReadAll(resp.Body)
			return struct{}{}, &APIError{
				Operation:  "token revocation",
				StatusCode: resp.StatusCode,
				Body:       string(body),
			}
		}

		return struct{}{}, nil
	})

	return err
}
