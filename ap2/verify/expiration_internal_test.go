package verify

import (
	"encoding/json"
	"errors"
	"math"
	"testing"
	"time"
)

func TestCheckMandateExpirationValidation(t *testing.T) {
	t.Parallel()

	now := time.Unix(2000, 0).UTC()

	cases := []struct {
		name         string
		claims       map[string]any
		expiresAt    int64
		skew         time.Duration
		allowMissing bool
		wantErr      error
	}{
		{
			name:         "MissingExpirationDisallowed",
			claims:       map[string]any{},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      ErrExpired,
		},
		{
			name:         "MissingExpirationAllowed",
			claims:       map[string]any{},
			expiresAt:    0,
			allowMissing: true,
			wantErr:      nil,
		},
		{
			name:         "ValidJSONNumberExp",
			claims:       map[string]any{"exp": json.Number("2500")},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      nil,
		},
		{
			name:         "ExpiredJSONNumberExp",
			claims:       map[string]any{"exp": json.Number("1000")},
			expiresAt:    3000,
			allowMissing: false,
			wantErr:      ErrExpired,
		},
		{
			name:         "ExpiredExpEvenWithAllowMissing",
			claims:       map[string]any{"exp": int64(2000)},
			expiresAt:    0,
			allowMissing: true,
			wantErr:      ErrExpired,
		},
		{
			name:         "ExpiredExpWithinSkew",
			claims:       map[string]any{"exp": int64(1995)},
			expiresAt:    0,
			skew:         10 * time.Second,
			allowMissing: false,
			wantErr:      nil,
		},
		{
			name:         "NonNumericStringExp",
			claims:       map[string]any{"exp": "9999999999"},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      ErrExpired,
		},
		{
			name:         "NilExp",
			claims:       map[string]any{"exp": nil},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      ErrExpired,
		},
		{
			name:         "NaNExp",
			claims:       map[string]any{"exp": math.NaN()},
			expiresAt:    0,
			allowMissing: true,
			wantErr:      ErrExpired,
		},
		{
			name:         "FutureNBF",
			claims:       map[string]any{"nbf": json.Number("3000"), "exp": json.Number("4000")},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      ErrNotYetValid,
		},
		{
			name:         "NonNumericNBF",
			claims:       map[string]any{"nbf": "1000", "exp": json.Number("4000")},
			expiresAt:    0,
			allowMissing: false,
			wantErr:      ErrNotYetValid,
		},
		{
			name:         "FutureNBFWithinSkew",
			claims:       map[string]any{"nbf": int64(2005), "exp": int64(4000)},
			expiresAt:    0,
			skew:         10 * time.Second,
			allowMissing: false,
			wantErr:      nil,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := checkMandateExpiration(tc.claims, tc.expiresAt, now, tc.skew, tc.allowMissing)
			if tc.wantErr == nil {
				if err != nil {
					t.Fatalf("checkMandateExpiration() unexpected error: %v", err)
				}
				return
			}
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("checkMandateExpiration() error = %v, want %v", err, tc.wantErr)
			}
		})
	}
}
