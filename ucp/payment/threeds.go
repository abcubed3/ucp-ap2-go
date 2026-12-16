package payment

import (
	"bytes"
	"cmp"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
)

// Standard UCP 2026-08-25 vendor-agnostic 3DS2 payment authentication constants.
const (
	ExtensionPaymentAuthentication = schema.PaymentAuthenticationExtensionID
	ActionDeviceDataCollection     = "dev.ucp.common.payment.device_data_collection"
	ActionThreeDSChallenge         = "dev.ucp.common.payment.three_ds_challenge"
)

// DeviceDataCollectionConfig models the UCP 2026-08-25 3DS2 device data
// collection action configuration payload.
type DeviceDataCollectionConfig = schema.DeviceDataCollectionConfig

// ThreeDSChallengeConfig models the UCP 2026-08-25 3DS2 ACS challenge action
// configuration payload.
type ThreeDSChallengeConfig = schema.ThreeDSChallengeConfig

// AuthenticationResult models the UCP 2026-08-25 3DS2 authentication outcome
// submitted on CompleteCheckoutRequest.Payment.AuthenticationResult.
type AuthenticationResult = schema.PaymentAuthenticationResult

// URLOption configures URL validation for 3DS2 action builders and parsers.
type URLOption func(*discovery.URLValidationOptions)

// WithAllowInsecureLoopback permits plain HTTP loopback URLs (localhost,
// 127.0.0.1, [::1]) in local development and in-process test harnesses.
func WithAllowInsecureLoopback(allow bool) URLOption {
	return func(o *discovery.URLValidationOptions) {
		o.AllowInsecureLoopback = allow
	}
}

func resolveURLOptions(opts []URLOption) discovery.URLValidationOptions {
	var cfg discovery.URLValidationOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&cfg)
		}
	}
	return cfg
}

// NewDeviceDataCollectionAction builds a validated UCP 2026-08-25
// dev.ucp.common.payment.device_data_collection [schema.Action] with cfg
// encoded into Action.Config and strict HTTPS/no-userinfo URL checks applied
// to MethodURL and NotificationURL.
func NewDeviceDataCollectionAction(id, target string, cfg DeviceDataCollectionConfig, opts ...URLOption) (schema.Action, error) {
	if strings.TrimSpace(id) == "" {
		return schema.Action{}, fmt.Errorf("%w: action id is required", ErrInvalidAuthAction)
	}
	if err := cfg.Validate(); err != nil {
		return schema.Action{}, fmt.Errorf("%w: %w", ErrInvalidAuthAction, err)
	}
	urlOpts := resolveURLOptions(opts)
	if _, err := discovery.ValidateURLWithOptions(cfg.MethodURL, urlOpts); err != nil {
		return schema.Action{}, fmt.Errorf("%w: method_url: %w", ErrInvalidAuthAction, err)
	}
	if cfg.NotificationURL != "" {
		if _, err := discovery.ValidateURLWithOptions(cfg.NotificationURL, urlOpts); err != nil {
			return schema.Action{}, fmt.Errorf("%w: notification_url: %w", ErrInvalidAuthAction, err)
		}
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		return schema.Action{}, fmt.Errorf("%w: marshaling device data collection config: %w", ErrInvalidAuthAction, err)
	}
	if err := ValidateRawJSONNoPAN(rawCfg); err != nil {
		return schema.Action{}, err
	}
	return schema.Action{
		ID:     id,
		Type:   ActionDeviceDataCollection,
		Target: cmp.Or(strings.TrimSpace(target), "$.payment"),
		Config: json.RawMessage(rawCfg),
	}, nil
}

// ParseDeviceDataCollectionAction decodes and validates the typed
// [DeviceDataCollectionConfig] carried in action.Config.
func ParseDeviceDataCollectionAction(action schema.Action, opts ...URLOption) (*DeviceDataCollectionConfig, error) {
	if action.Type != ActionDeviceDataCollection {
		return nil, fmt.Errorf("%w: action type %q != %q", ErrInvalidAuthAction, action.Type, ActionDeviceDataCollection)
	}
	trimmed := bytes.TrimSpace(action.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%w: missing device_data_collection config", ErrInvalidAuthAction)
	}
	if err := ValidateRawJSONNoPAN(trimmed); err != nil {
		return nil, err
	}
	var cfg DeviceDataCollectionConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("%w: decoding device_data_collection config: %w", ErrInvalidAuthAction, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuthAction, err)
	}
	urlOpts := resolveURLOptions(opts)
	if _, err := discovery.ValidateURLWithOptions(cfg.MethodURL, urlOpts); err != nil {
		return nil, fmt.Errorf("%w: method_url: %w", ErrInvalidAuthAction, err)
	}
	if cfg.NotificationURL != "" {
		if _, err := discovery.ValidateURLWithOptions(cfg.NotificationURL, urlOpts); err != nil {
			return nil, fmt.Errorf("%w: notification_url: %w", ErrInvalidAuthAction, err)
		}
	}
	return &cfg, nil
}

// NewThreeDSChallengeAction builds a validated UCP 2026-08-25
// dev.ucp.common.payment.three_ds_challenge [schema.Action] with cfg encoded
// into Action.Config and strict HTTPS/no-userinfo URL checks applied to ACSURL
// and optional continueURL.
func NewThreeDSChallengeAction(id, target, continueURL string, cfg ThreeDSChallengeConfig, opts ...URLOption) (schema.Action, error) {
	if strings.TrimSpace(id) == "" {
		return schema.Action{}, fmt.Errorf("%w: action id is required", ErrInvalidAuthAction)
	}
	if err := cfg.Validate(); err != nil {
		return schema.Action{}, fmt.Errorf("%w: %w", ErrInvalidAuthAction, err)
	}
	urlOpts := resolveURLOptions(opts)
	if _, err := discovery.ValidateURLWithOptions(cfg.ACSURL, urlOpts); err != nil {
		return schema.Action{}, fmt.Errorf("%w: acs_url: %w", ErrInvalidAuthAction, err)
	}
	if continueURL != "" {
		if _, err := discovery.ValidateContinueURLWithOptions(continueURL, urlOpts); err != nil {
			return schema.Action{}, fmt.Errorf("%w: continue_url: %w", ErrInvalidAuthAction, err)
		}
	}
	rawCfg, err := json.Marshal(cfg)
	if err != nil {
		return schema.Action{}, fmt.Errorf("%w: marshaling three_ds_challenge config: %w", ErrInvalidAuthAction, err)
	}
	if err := ValidateRawJSONNoPAN(rawCfg); err != nil {
		return schema.Action{}, err
	}
	return schema.Action{
		ID:          id,
		Type:        ActionThreeDSChallenge,
		Target:      cmp.Or(strings.TrimSpace(target), "$.payment"),
		Config:      json.RawMessage(rawCfg),
		ContinueURL: continueURL,
	}, nil
}

// ParseThreeDSChallengeAction decodes and validates the typed
// [ThreeDSChallengeConfig] carried in action.Config.
func ParseThreeDSChallengeAction(action schema.Action, opts ...URLOption) (*ThreeDSChallengeConfig, error) {
	if action.Type != ActionThreeDSChallenge {
		return nil, fmt.Errorf("%w: action type %q != %q", ErrInvalidAuthAction, action.Type, ActionThreeDSChallenge)
	}
	trimmed := bytes.TrimSpace(action.Config)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, fmt.Errorf("%w: missing three_ds_challenge config", ErrInvalidAuthAction)
	}
	if err := ValidateRawJSONNoPAN(trimmed); err != nil {
		return nil, err
	}
	var cfg ThreeDSChallengeConfig
	if err := json.Unmarshal(trimmed, &cfg); err != nil {
		return nil, fmt.Errorf("%w: decoding three_ds_challenge config: %w", ErrInvalidAuthAction, err)
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidAuthAction, err)
	}
	urlOpts := resolveURLOptions(opts)
	if _, err := discovery.ValidateURLWithOptions(cfg.ACSURL, urlOpts); err != nil {
		return nil, fmt.Errorf("%w: acs_url: %w", ErrInvalidAuthAction, err)
	}
	if action.ContinueURL != "" {
		if _, err := discovery.ValidateContinueURLWithOptions(action.ContinueURL, urlOpts); err != nil {
			return nil, fmt.Errorf("%w: continue_url: %w", ErrInvalidAuthAction, err)
		}
	}
	return &cfg, nil
}

// FindAuthenticationActions returns all 3DS2 payment authentication actions
// (device_data_collection and three_ds_challenge) from actions in order.
func FindAuthenticationActions(actions []schema.Action) []schema.Action {
	var out []schema.Action
	for _, act := range actions {
		if act.Type == ActionDeviceDataCollection || act.Type == ActionThreeDSChallenge {
			out = append(out, act)
		}
	}
	return out
}

// AttachAuthenticationResult validates res and attaches it to
// req.Payment.AuthenticationResult on a [schema.CompleteCheckoutRequest].
func AttachAuthenticationResult(req *schema.CompleteCheckoutRequest, res AuthenticationResult) error {
	if req == nil {
		return fmt.Errorf("%w: nil CompleteCheckoutRequest", ErrInvalidAuthAction)
	}
	if err := res.Validate(); err != nil {
		return fmt.Errorf("%w: %w", ErrInvalidAuthAction, err)
	}
	cp := res
	cp.Extensions = schema.CloneExtensions(res.Extensions)
	if req.Payment == nil {
		req.Payment = &schema.PaymentBlock{}
	}
	req.Payment.AuthenticationResult = &cp
	return nil
}

// ExtractAuthenticationResult returns any 3DS2 [AuthenticationResult] attached
// to req.Payment.AuthenticationResult, req.AuthenticationResult, or
// req.Extensions[ExtensionPaymentAuthentication].
func ExtractAuthenticationResult(req *schema.CompleteCheckoutRequest) (*AuthenticationResult, bool, error) {
	if req == nil {
		return nil, false, nil
	}
	if req.Payment != nil && req.Payment.AuthenticationResult != nil {
		return req.Payment.AuthenticationResult, true, nil
	}
	if req.AuthenticationResult != nil {
		return req.AuthenticationResult, true, nil
	}
	var res AuthenticationResult
	ok, err := schema.DecodeExtension(req.Extensions, ExtensionPaymentAuthentication, &res)
	if !ok || err != nil {
		return nil, ok, err
	}
	return &res, true, nil
}
