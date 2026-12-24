package discovery

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/abcubed3/ucp-ap2-go/ucp/internal/profilehttp"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema/legacy"
)

// WellKnownPath is the standard well-known HTTP path for serving a UCP
// merchant discovery profile document.
const WellKnownPath = "/.well-known/ucp"

// HandlerConfig configures [NewHandler] for serving UCP /.well-known/ucp
// discovery profiles with validation, ?version= query selection, strong
// SHA-256 ETag / If-None-Match 304 revalidation, and Cache-Control headers.
type HandlerConfig struct {
	// Profile optionally supplies a single static discovery profile.
	// When both Profile and Profiles are provided, Profile is used as the
	// primary profile ahead of Profiles.
	Profile *Profile

	// Profiles optionally supplies ordered static discovery profiles (primary
	// profile first) for multi-version ?version= selection.
	Profiles []*Profile

	// ProfileProvider optionally supplies profiles dynamically per request
	// (primary profile first), enabling live JWK rotation or multi-tenant
	// profile resolution. When set, ProfileProvider takes precedence over
	// Profile and Profiles.
	ProfileProvider func(r *http.Request) ([]*Profile, error)

	// StrictVersion rejects requests whose ?version= query parameter does not
	// match any configured profile with HTTP 404 JSON instead of falling back
	// to the primary profile.
	StrictVersion bool

	// CacheMaxAge sets the Cache-Control max-age directive (default 5m,
	// emitting "public, max-age=300"). A negative value emits
	// "Cache-Control: no-store".
	CacheMaxAge time.Duration

	// AllowInsecureLoopback permits plain HTTP loopback URLs when validating
	// profile authority declarations.
	AllowInsecureLoopback bool

	// CodecRegistry optionally supplies [*schema.CodecRegistry] adapters used
	// to down-convert non-canonical profile versions (e.g. "2026-04-08",
	// "2026-01-23", "2026-01-11") before marshaling and ETag computation.
	CodecRegistry *schema.CodecRegistry

	// LegacyCodecs enables the built-in down-level UCP "2026-04-08",
	// "2026-01-23", and "2026-01-11" profile down-conversion adapters (cloning
	// CodecRegistry or [schema.DefaultCodecRegistry] without mutating globals).
	LegacyCodecs bool
}

type preparedProfile struct {
	version string
	body    []byte
	etag    string
}

// NewHandler constructs an [http.Handler] serving validated UCP discovery
// profile JSON documents (typically mounted at [WellKnownPath]) with ?version=
// selection, Cache-Control, strong SHA-256 ETag, If-None-Match 304, HEAD, and
// 405 Allow: GET, HEAD handling.
//
// For static configurations (Profile / Profiles), validation, JSON marshaling,
// and ETag computation are performed once at construction time so hot-path
// requests avoid repeated encoding and validation.
func NewHandler(cfg HandlerConfig) (http.Handler, error) {
	urlOpts := URLValidationOptions{AllowInsecureLoopback: cfg.AllowInsecureLoopback}
	cacheControl := profilehttp.FormatCacheControl(cfg.CacheMaxAge)
	codecReg := cfg.CodecRegistry
	if cfg.LegacyCodecs {
		if codecReg != nil {
			codecReg = codecReg.Clone()
		} else {
			codecReg = schema.DefaultCodecRegistry().Clone()
		}
		legacy.Register(codecReg)
	}

	if cfg.ProfileProvider != nil {
		provider := cfg.ProfileProvider
		strict := cfg.StrictVersion
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !profilehttp.CheckMethodGetOrHead(w, r) {
				return
			}
			profiles, err := provider(r)
			if err != nil {
				profilehttp.WriteJSONError(w, r, http.StatusInternalServerError,
					[]byte(`{"code":"profile_unavailable","message":"failed to load discovery profile"}`))
				return
			}
			var nonNil []*Profile
			for _, p := range profiles {
				if p != nil {
					nonNil = append(nonNil, p)
				}
			}
			if len(nonNil) == 0 {
				profilehttp.WriteJSONError(w, r, http.StatusInternalServerError,
					[]byte(`{"code":"profile_unavailable","message":"failed to load discovery profile"}`))
				return
			}

			selected, found := selectDynamicProfile(nonNil, requestedVersion(r))
			if !found && strict {
				profilehttp.WriteJSONError(w, r, http.StatusNotFound,
					[]byte(`{"code":"version_not_found","message":"requested discovery profile version is not supported"}`))
				return
			}
			if selected == nil {
				selected = nonNil[0]
			}

			prepared, err := prepareProfile(selected, urlOpts, codecReg)
			if err != nil {
				profilehttp.WriteJSONError(w, r, http.StatusInternalServerError,
					[]byte(`{"code":"invalid_profile","message":"discovery profile validation failed"}`))
				return
			}
			profilehttp.WriteProfileResponse(w, r, prepared.body, prepared.etag, cacheControl)
		}), nil
	}

	rawProfiles := collectStaticProfiles(cfg.Profile, cfg.Profiles)
	if len(rawProfiles) == 0 {
		return nil, errors.New("discovery: at least one profile or ProfileProvider is required")
	}

	preparedList := make([]preparedProfile, 0, len(rawProfiles))
	byVersion := make(map[string]preparedProfile, len(rawProfiles))
	for i, p := range rawProfiles {
		prep, err := prepareProfile(p, urlOpts, codecReg)
		if err != nil {
			return nil, fmt.Errorf("discovery: invalid profile at index %d: %w", i, err)
		}
		preparedList = append(preparedList, prep)
		if _, exists := byVersion[prep.version]; !exists {
			byVersion[prep.version] = prep
		}
	}

	primary := preparedList[0]
	strict := cfg.StrictVersion

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !profilehttp.CheckMethodGetOrHead(w, r) {
			return
		}
		chosen := primary
		if reqVer := requestedVersion(r); reqVer != "" {
			if match, ok := byVersion[reqVer]; ok {
				chosen = match
			} else if strict {
				profilehttp.WriteJSONError(w, r, http.StatusNotFound,
					[]byte(`{"code":"version_not_found","message":"requested discovery profile version is not supported"}`))
				return
			}
		}
		profilehttp.WriteProfileResponse(w, r, chosen.body, chosen.etag, cacheControl)
	}), nil
}

func collectStaticProfiles(primary *Profile, rest []*Profile) []*Profile {
	out := make([]*Profile, 0, 1+len(rest))
	if primary != nil {
		out = append(out, primary)
	}
	for _, p := range rest {
		if p != nil {
			out = append(out, p)
		}
	}
	return out
}

func requestedVersion(r *http.Request) string {
	if r == nil || r.URL == nil {
		return ""
	}
	return strings.TrimSpace(r.URL.Query().Get("version"))
}

func selectDynamicProfile(profiles []*Profile, reqVer string) (*Profile, bool) {
	if reqVer == "" {
		return profiles[0], true
	}
	for _, candidate := range profiles {
		if candidate != nil && candidate.UCP.Version == reqVer {
			return candidate, true
		}
	}
	return nil, false
}

func prepareProfile(prof *Profile, urlOpts URLValidationOptions, codecReg *schema.CodecRegistry) (preparedProfile, error) {
	if prof == nil {
		return preparedProfile{}, errors.New("discovery: nil profile")
	}
	cp := CloneProfile(prof)
	if err := cp.Validate(); err != nil {
		return preparedProfile{}, fmt.Errorf("discovery: invalid profile: %w", err)
	}
	if err := VerifyProfileAuthoritiesWithOptions(cp, urlOpts); err != nil {
		return preparedProfile{}, fmt.Errorf("discovery: verifying profile authorities: %w", err)
	}
	body, err := json.Marshal(cp)
	if err != nil {
		return preparedProfile{}, fmt.Errorf("discovery: marshaling profile: %w", err)
	}
	if codecReg != nil && cp.UCP.Version != "" && cp.UCP.Version != schema.SpecVersion {
		if c, ok := codecReg.Codec(cp.UCP.Version); ok {
			if rc, isRaw := c.(schema.RawVersionCodec); isRaw && rc != nil {
				down, downErr := rc.DownconvertResponseJSON("profile", body)
				if downErr != nil {
					return preparedProfile{}, fmt.Errorf("discovery: down-converting %s profile: %w", cp.UCP.Version, downErr)
				}
				body = down
			}
		}
	}
	return preparedProfile{
		version: cp.UCP.Version,
		body:    body,
		etag:    profilehttp.ComputeETag(body),
	}, nil
}
