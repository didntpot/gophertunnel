package login

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// TestEncodeWrongClock tests that the claim Encode adds to the login chain is valid at the time the
// multiplayer token was issued at, whatever the local clock says.
func TestEncodeWrongClock(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Key: key, Algorithm: jose.ES384}, &jose.SignerOptions{
		ExtraHeaders: map[jose.HeaderKey]any{"x5u": MarshalPublicKey(&key.PublicKey)},
	})
	if err != nil {
		t.Fatal(err)
	}
	sign := func(claims jwt.Claims) string {
		token, err := jwt.Signed(signer).Claims(claims).Serialize()
		if err != nil {
			t.Fatal(err)
		}
		return token
	}
	loginChain, err := json.Marshal(certificate{Chain: chain{sign(jwt.Claims{})}})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	for name, test := range map[string]struct {
		token string
		want  time.Time
	}{
		"right clock":         {sign(jwt.Claims{IssuedAt: jwt.NewNumericDate(now)}), now},
		"clock 14 hours slow": {sign(jwt.Claims{IssuedAt: jwt.NewNumericDate(now.Add(14 * time.Hour))}), now.Add(14 * time.Hour)},
		"clock 14 hours fast": {sign(jwt.Claims{IssuedAt: jwt.NewNumericDate(now.Add(-14 * time.Hour))}), now.Add(-14 * time.Hour)},
		"no issue time":       {sign(jwt.Claims{}), now},
		"no token":            {"", now},
	} {
		t.Run(name, func(t *testing.T) {
			req, err := parseLoginRequest(Encode(string(loginChain), ClientData{}, key, test.token, false))
			if err != nil {
				t.Fatal(err)
			}
			var claims jwt.Claims
			if err := parseFullClaim(req.Certificate.Chain[0], &key.PublicKey, &claims); err != nil {
				t.Fatal(err)
			}
			if err := claims.Validate(jwt.Expected{Time: test.want}); err != nil {
				t.Fatalf("validate claim: %v", err)
			}
			for _, d := range []time.Duration{-7 * time.Hour, 7 * time.Hour} {
				if err := claims.Validate(jwt.Expected{Time: test.want.Add(d)}); err == nil {
					t.Fatalf("claim is still valid %v from the time the token was issued at", d)
				}
			}
		})
	}
}
