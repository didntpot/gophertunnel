package service

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/google/uuid"
)

// TestTokenWrongClock tests that a Token issued by a service whose time differs from that of the local
// clock is accepted, and that it expires once its lifetime has passed rather than when the local clock
// reaches ValidUntil.
func TestTokenWrongClock(t *testing.T) {
	for name, ahead := range map[string]time.Duration{
		"right clock":          0,
		"clock 5 minutes slow": 5 * time.Minute,
		"clock 14 hours slow":  14 * time.Hour,
		"clock 5 minutes fast": -5 * time.Minute,
		"clock 14 hours fast":  -14 * time.Hour,
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				env := testEnvironment(testService{ahead: ahead, lifetime: time.Hour})
				user := UserConfig{TokenType: TokenTypePlayFab, Token: "ticket"}
				token, err := env.Token(context.Background(), TokenConfig{User: user})
				if err != nil {
					t.Fatalf("request token: %v", err)
				}
				if token, err = env.Renew(context.Background(), token, user); err != nil {
					t.Fatalf("renew token: %v", err)
				}
				time.Sleep(58 * time.Minute)
				if !token.Valid() || !tokenRenewable(token) {
					t.Fatal("token expired before its lifetime passed")
				}
				time.Sleep(time.Minute + time.Second)
				if token.Valid() || !tokenRenewable(token) {
					t.Fatal("token about to expire must only be renewable")
				}
				time.Sleep(time.Minute)
				if tokenRenewable(token) {
					t.Fatal("token is renewable after it expired")
				}
			})
		})
	}
}

// TestTokenExpiredWhenIssued tests that a Token that had already expired by the time of the service that
// issued it is refused, even if ValidUntil is later than the time of the local clock.
func TestTokenExpiredWhenIssued(t *testing.T) {
	env := testEnvironment(testService{ahead: 14 * time.Hour, lifetime: -time.Hour})
	if _, err := env.Token(context.Background(), TokenConfig{User: UserConfig{Token: "ticket"}}); err == nil {
		t.Fatal("token that had already expired was accepted")
	}
}

// testEnvironment returns an AuthorizationEnvironment that sends its requests to the testService passed.
func testEnvironment(s testService) *AuthorizationEnvironment {
	return &AuthorizationEnvironment{ServiceURI: &url.URL{Scheme: "https", Host: "authorization.test"}, HTTPClient: &http.Client{Transport: s}}
}

// testService is an authorization service whose clock is ahead of the local clock. The tokens it issues
// expire after the lifetime.
type testService struct {
	ahead, lifetime time.Duration
}

// RoundTrip ...
func (s testService) RoundTrip(req *http.Request) (*http.Response, error) {
	now := time.Now().Add(s.ahead)
	claims, err := json.Marshal(map[string]any{
		"iat":  now.Unix(),
		"nbf":  now.Unix(),
		"exp":  now.Add(s.lifetime).Unix(),
		"pmid": uuid.NewString(),
	})
	if err != nil {
		return nil, err
	}
	body, err := json.Marshal(map[string]any{"result": map[string]any{
		"authorizationHeader": "MCToken e30." + base64.RawURLEncoding.EncodeToString(claims) + ".c2ln",
		"validUntil":          now.Add(s.lifetime),
	}})
	if err != nil {
		return nil, err
	}
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Date": {now.UTC().Format(http.TimeFormat)}},
		Body:       io.NopCloser(strings.NewReader(string(body))),
		Request:    req,
	}, nil
}
