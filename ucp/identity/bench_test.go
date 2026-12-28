package identity

import (
	"testing"
	"time"
)

func BenchmarkCachingTokenSourceAccessTokenFastPath(b *testing.B) {
	now := time.Unix(1_700_000_000, 0).UTC()
	ts, err := NewRefreshingTokenSource(
		nil,
		&AuthorizationServerMetadata{Issuer: "https://auth.example", TokenEndpoint: "https://auth.example/token"},
		RefreshRequest{ClientAuth: ClientAuth{ClientID: "c1"}, RefreshToken: "rt_bench"},
		&TokenResponse{AccessToken: "tok_cached", ExpiresIn: 3600, IssuedAt: now},
		WithTokenSourceClock(func() time.Time { return now }),
	)
	if err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := ts.AccessToken(b.Context()); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func BenchmarkScrubSecrets(b *testing.B) {
	b.ReportAllocs()
	for b.Loop() {
		_ = ScrubSecrets("oauth failed for https://user:pass@auth.example with Bearer abcdef", "secret_val")
	}
}
