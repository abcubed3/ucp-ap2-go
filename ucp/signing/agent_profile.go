package signing

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/internal/profilehttp"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// WellKnownAgentProfilePath is the standard well-known path for hosting a
// platform or agent UCP discovery profile and P-256 signing keys.
const WellKnownAgentProfilePath = "/.well-known/ucp-agent"

// AgentProfileConfig configures [NewAgentProfileHandler] for serving a
// /.well-known/ucp-agent (or /.well-known/ucp) profile document with P-256
// public JWKs and HTTP caching headers compatible with [discovery.Fetcher].
type AgentProfileConfig struct {
	// Profile optionally supplies a pre-built discovery profile directly.
	Profile *discovery.Profile
	// ProfileProvider optionally supplies a dynamic profile per request,
	// enabling live P-256 JWK rotation without restarting the HTTP server.
	ProfileProvider func(ctx context.Context) (*discovery.Profile, error)

	// Version sets ucp.version when Profile and ProfileProvider are nil
	// (defaults to [schema.SpecVersion]).
	Version         string
	Services        map[string][]discovery.ServiceBinding
	Capabilities    map[string][]discovery.CapabilityEntry
	PaymentHandlers map[string][]discovery.PaymentHandlerEntry
	MapOrder        map[string][]string

	// Keys supplies pre-encoded P-256 JWKs published in the profile's "keys" array.
	Keys []discovery.SigningKey
	// PublicKeys maps key IDs (kid) to ECDSA P-256 public keys converted to JWKs
	// and appended in deterministic sorted kid order.
	PublicKeys map[string]*ecdsa.PublicKey

	// CacheMaxAge sets the Cache-Control max-age directive (default 5m).
	// A negative value emits "Cache-Control: no-store".
	CacheMaxAge time.Duration
	// AllowInsecureLoopback permits plain HTTP loopback URLs when validating
	// profile authority declarations.
	AllowInsecureLoopback bool
}

// NewAgentProfileHandler constructs an [http.Handler] serving a validated UCP
// agent profile JSON document (e.g. at [WellKnownAgentProfilePath]) with ECDSA
// P-256 public JWKs, Cache-Control, and strong ETag / If-None-Match support
// compatible with [discovery.Fetcher] and [ProfileKeyResolver].
func NewAgentProfileHandler(cfg AgentProfileConfig) (http.Handler, error) {
	urlOpts := discovery.URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	cacheControl := profilehttp.FormatCacheControl(cfg.CacheMaxAge)

	if cfg.ProfileProvider != nil {
		provider := cfg.ProfileProvider
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !profilehttp.CheckMethodGetOrHead(w, r) {
				return
			}
			prof, err := provider(r.Context())
			if err != nil || prof == nil {
				profilehttp.WriteJSONError(w, r, http.StatusInternalServerError,
					[]byte(`{"code":"profile_unavailable","message":"failed to load agent profile"}`))
				return
			}
			body, etag, err := marshalValidatedAgentProfile(prof, urlOpts)
			if err != nil {
				profilehttp.WriteJSONError(w, r, http.StatusInternalServerError,
					[]byte(`{"code":"invalid_profile","message":"agent profile validation failed"}`))
				return
			}
			profilehttp.WriteProfileResponse(w, r, body, etag, cacheControl)
		}), nil
	}

	prof, err := buildAgentProfile(cfg)
	if err != nil {
		return nil, err
	}
	body, etag, err := marshalValidatedAgentProfile(prof, urlOpts)
	if err != nil {
		return nil, err
	}

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !profilehttp.CheckMethodGetOrHead(w, r) {
			return
		}
		profilehttp.WriteProfileResponse(w, r, body, etag, cacheControl)
	}), nil
}

func buildAgentProfile(cfg AgentProfileConfig) (*discovery.Profile, error) {
	var prof *discovery.Profile
	if cfg.Profile != nil {
		prof = discovery.CloneProfile(cfg.Profile)
	} else {
		ver := strings.TrimSpace(cfg.Version)
		if ver == "" {
			ver = schema.SpecVersion
		}
		prof = &discovery.Profile{
			UCP: discovery.ProfileUCPMeta{
				Version:         ver,
				Services:        cfg.Services,
				Capabilities:    cfg.Capabilities,
				PaymentHandlers: cfg.PaymentHandlers,
				MapOrder:        cfg.MapOrder,
			},
		}
	}
	if prof.UCP.Version == "" {
		prof.UCP.Version = schema.SpecVersion
	}
	if prof.UCP.Services == nil {
		prof.UCP.Services = map[string][]discovery.ServiceBinding{}
	}
	if prof.UCP.PaymentHandlers == nil {
		prof.UCP.PaymentHandlers = map[string][]discovery.PaymentHandlerEntry{}
	}

	if len(cfg.Keys) > 0 {
		prof.Keys = append(prof.Keys, cfg.Keys...)
	}
	for _, kid := range slices.Sorted(maps.Keys(cfg.PublicKeys)) {
		if strings.TrimSpace(kid) == "" {
			return nil, fmt.Errorf("%w: empty kid in agent profile PublicKeys", ErrKeyNotFound)
		}
		jwk, err := ECDSAPublicKeyToJWK(kid, cfg.PublicKeys[kid])
		if err != nil {
			return nil, fmt.Errorf("signing: encoding agent public key %q: %w", kid, err)
		}
		prof.Keys = append(prof.Keys, jwk)
	}
	return prof, nil
}

func marshalValidatedAgentProfile(prof *discovery.Profile, urlOpts discovery.URLValidationOptions) ([]byte, string, error) {
	if prof == nil {
		return nil, "", errors.New("signing: nil agent profile")
	}
	cp := discovery.CloneProfile(prof)
	if cp.UCP.Version == "" {
		cp.UCP.Version = schema.SpecVersion
	}
	if cp.UCP.Services == nil {
		cp.UCP.Services = map[string][]discovery.ServiceBinding{}
	}
	if cp.UCP.PaymentHandlers == nil {
		cp.UCP.PaymentHandlers = map[string][]discovery.PaymentHandlerEntry{}
	}
	for i, k := range cp.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		if _, err := JWKToECDSAPublicKey(k); err != nil {
			return nil, "", fmt.Errorf("signing: invalid P-256 signing key at keys[%d]: %w", i, err)
		}
	}
	if err := cp.Validate(); err != nil {
		return nil, "", fmt.Errorf("signing: invalid agent profile: %w", err)
	}
	if err := discovery.VerifyProfileAuthoritiesWithOptions(cp, urlOpts); err != nil {
		return nil, "", fmt.Errorf("signing: verifying agent profile authorities: %w", err)
	}

	body, err := json.Marshal(cp)
	if err != nil {
		return nil, "", fmt.Errorf("signing: marshaling agent profile: %w", err)
	}
	return body, profilehttp.ComputeETag(body), nil
}
