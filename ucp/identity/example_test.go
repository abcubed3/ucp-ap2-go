package identity_test

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"ucp.abcubed3.dev/identity"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func ExampleBuildAuthorizationURL() {
	meta := &identity.AuthorizationServerMetadata{
		Issuer:                        "https://auth.merchant.example",
		AuthorizationEndpoint:         "https://auth.merchant.example/oauth/authorize",
		CodeChallengeMethodsSupported: []string{identity.CodeChallengeMethodS256},
	}
	challenge, _ := identity.PKCEChallengeS256("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")
	u, err := identity.BuildAuthorizationURL(meta, identity.AuthorizationRequest{
		ClientID:      "agent-client-1",
		RedirectURI:   "https://agent.example/callback",
		Scopes:        []string{identity.ScopeCheckoutManage},
		State:         "state-1",
		CodeChallenge: challenge,
	})
	if err != nil {
		fmt.Println("error:", err)
		return
	}
	fmt.Println(u)
	// Output:
	// https://auth.merchant.example/oauth/authorize?client_id=agent-client-1&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=S256&redirect_uri=https%3A%2F%2Fagent.example%2Fcallback&response_type=code&scope=dev.ucp.shopping.checkout%3Amanage&state=state-1
}

func ExampleNewRefreshingTokenSource() {
	now := time.Unix(1750000000, 0).UTC()
	clock := func() time.Time { return now }

	// Offline stub simulating an OAuth 2.0 token endpoint that rotates refresh tokens.
	httpClient := &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: http.StatusOK,
				Header:     http.Header{"Content-Type": []string{"application/json"}},
				Body: io.NopCloser(strings.NewReader(
					`{"access_token":"at_2","token_type":"Bearer","expires_in":120,"refresh_token":"rt_2"}`,
				)),
			}, nil
		}),
	}

	client := identity.NewClient(
		identity.WithClientHTTPClient(httpClient),
		identity.WithClientClock(clock),
	)
	meta := &identity.AuthorizationServerMetadata{
		Issuer:        "https://auth.merchant.example",
		TokenEndpoint: "https://auth.merchant.example/oauth/token",
	}
	initial := &identity.TokenResponse{
		AccessToken:  "at_1",
		TokenType:    "Bearer",
		ExpiresIn:    60,
		RefreshToken: "rt_1",
		IssuedAt:     now,
	}

	var rotatedRT string
	src, err := identity.NewRefreshingTokenSource(
		client,
		meta,
		identity.RefreshRequest{
			ClientAuth: identity.ClientAuth{
				ClientID:     "agent-client-1",
				ClientSecret: "client-secret",
			},
		},
		initial,
		identity.WithEarlyExpiry(10*time.Second),
		identity.WithTokenSourceClock(clock),
		identity.WithOnRefresh(func(_ context.Context, tok *identity.TokenResponse) error {
			rotatedRT = tok.RefreshToken
			return nil
		}),
	)
	if err != nil {
		fmt.Println("error:", err)
		return
	}

	// Cache hit before the early-expiry window.
	tok1, _ := src.AccessToken(context.Background())

	// Advance into the 10s early-expiry window to trigger a refresh.
	now = now.Add(55 * time.Second)
	tok2, _ := src.AccessToken(context.Background())

	fmt.Printf("cached=%s refreshed=%s rotated_rt=%s\n", tok1, tok2, rotatedRT)
	// Output:
	// cached=at_1 refreshed=at_2 rotated_rt=rt_2
}
