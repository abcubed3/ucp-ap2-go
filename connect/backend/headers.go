package backend

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	ucprpcv1 "github.com/abcubed3/ucp-ap2-go/connect/gen/ucprpcv1"
	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/identity"
	"github.com/abcubed3/ucp-ap2-go/ucp/schema"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport"
)

// Forwarded internal microservice context headers matching ucp/transport/proxy
// conventions. Identity headers are only honored by [NewServer] when
// [WithTrustForwardedIdentity](true) is explicitly configured.
const (
	// HeaderNegotiatedVersion carries the negotiated UCP specification version.
	HeaderNegotiatedVersion = transport.HeaderNegotiatedVersion
	// HeaderSessionID carries the negotiated or checkout session identifier.
	HeaderSessionID = "UCP-Session-Id"
	// HeaderIdentitySubject carries the authenticated buyer OAuth subject (sub).
	HeaderIdentitySubject = "UCP-Identity-Subject"
	// HeaderIdentityIssuer carries the authenticated OAuth issuer (iss).
	HeaderIdentityIssuer = "UCP-Identity-Issuer"
	// HeaderIdentityScopes carries space-delimited OAuth scopes.
	HeaderIdentityScopes = "UCP-Identity-Scopes"
	// HeaderIdentityClientID carries the authenticated OAuth client_id.
	HeaderIdentityClientID = "UCP-Identity-Client-Id"
)

const (
	headerIdempotencyKey = "Idempotency-Key"
	headerUCPAgent       = "UCP-Agent"
	headerAuthorization  = "Authorization"

	serviceName     = "ucp.rpc.v1.UCPService"
	servicePrefix   = "/" + serviceName + "/"
	procedureInvoke = servicePrefix + "Invoke"

	procSearchCatalog       = servicePrefix + "SearchCatalog"
	procSearchCatalogStream = servicePrefix + "SearchCatalogStream"
	procLookupCatalog       = servicePrefix + "LookupCatalog"
	procGetProduct          = servicePrefix + "GetProduct"
	procLookupCatalogItem   = servicePrefix + "LookupCatalogItem"
	procSearchLocations     = servicePrefix + "SearchLocations"
	procSearchLocationsStream = servicePrefix + "SearchLocationsStream"
	procLookupLocation      = servicePrefix + "LookupLocation"
	procLookupLocations   = servicePrefix + "LookupLocations"
	procAsk               = servicePrefix + "Ask"
	procCreateCart        = servicePrefix + "CreateCart"
	procGetCart           = servicePrefix + "GetCart"
	procUpdateCart        = servicePrefix + "UpdateCart"
	procCancelCart        = servicePrefix + "CancelCart"
	procCreateCheckout    = servicePrefix + "CreateCheckout"
	procGetCheckout       = servicePrefix + "GetCheckout"
	procUpdateCheckout    = servicePrefix + "UpdateCheckout"
	procCompleteCheckout  = servicePrefix + "CompleteCheckout"
	procCancelCheckout    = servicePrefix + "CancelCheckout"
	procGetOrder          = servicePrefix + "GetOrder"
	procUpdateOrder       = servicePrefix + "UpdateOrder"
	procCancelOrder       = servicePrefix + "CancelOrder"
)

type opProcedure struct {
	op   string
	proc string
}

var unaryOperationProcedures = []opProcedure{
	{op: transport.OpSearchCatalog, proc: procSearchCatalog},
	{op: transport.OpLookupCatalog, proc: procLookupCatalog},
	{op: transport.OpGetProduct, proc: procGetProduct},
	{op: transport.OpLookupCatalogItem, proc: procLookupCatalogItem},
	{op: transport.OpSearchLocations, proc: procSearchLocations},
	{op: transport.OpLookupLocation, proc: procLookupLocation},
	{op: transport.OpLookupLocations, proc: procLookupLocations},
	{op: transport.OpAsk, proc: procAsk},
	{op: transport.OpCreateCart, proc: procCreateCart},
	{op: transport.OpGetCart, proc: procGetCart},
	{op: transport.OpUpdateCart, proc: procUpdateCart},
	{op: transport.OpCancelCart, proc: procCancelCart},
	{op: transport.OpCreateCheckout, proc: procCreateCheckout},
	{op: transport.OpGetCheckout, proc: procGetCheckout},
	{op: transport.OpUpdateCheckout, proc: procUpdateCheckout},
	{op: transport.OpCompleteCheckout, proc: procCompleteCheckout},
	{op: transport.OpCancelCheckout, proc: procCancelCheckout},
	{op: transport.OpGetOrder, proc: procGetOrder},
	{op: transport.OpUpdateOrder, proc: procUpdateOrder},
	{op: transport.OpCancelOrder, proc: procCancelOrder},
}

func cleanHeaderValue(v string) string {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, "\r\n\x00") {
		return ""
	}
	return v
}

func extractForwardedIdentity(hdr http.Header) *identity.LinkedIdentity {
	if len(hdr) == 0 {
		return nil
	}
	sub := cleanHeaderValue(hdr.Get(HeaderIdentitySubject))
	if sub == "" {
		return nil
	}
	linked := &identity.LinkedIdentity{
		Subject:  sub,
		Issuer:   cleanHeaderValue(hdr.Get(HeaderIdentityIssuer)),
		ClientID: cleanHeaderValue(hdr.Get(HeaderIdentityClientID)),
	}
	if rawScopes := cleanHeaderValue(hdr.Get(HeaderIdentityScopes)); rawScopes != "" {
		linked.Scopes = identity.ParseScopes(rawScopes)
	}
	return linked
}

func injectForwardedIdentity(hdr http.Header, id *identity.LinkedIdentity) {
	if hdr == nil || id == nil {
		return
	}
	sub := cleanHeaderValue(id.Subject)
	if sub == "" {
		return
	}
	hdr.Set(HeaderIdentitySubject, sub)
	if iss := cleanHeaderValue(id.Issuer); iss != "" {
		hdr.Set(HeaderIdentityIssuer, iss)
	}
	if cid := cleanHeaderValue(id.ClientID); cid != "" {
		hdr.Set(HeaderIdentityClientID, cid)
	}
	if len(id.Scopes) > 0 {
		var clean []string
		for _, s := range id.Scopes {
			if cs := cleanHeaderValue(s); cs != "" {
				clean = append(clean, cs)
			}
		}
		if len(clean) > 0 {
			hdr.Set(HeaderIdentityScopes, strings.Join(clean, " "))
		}
	}
}

func deleteIdentityHeaders(hdr http.Header) {
	if hdr == nil {
		return
	}
	hdr.Del(HeaderIdentitySubject)
	hdr.Del(HeaderIdentityIssuer)
	hdr.Del(HeaderIdentityScopes)
	hdr.Del(HeaderIdentityClientID)
}

func isHopByHopOrTransportHeader(k string) bool {
	canon := http.CanonicalHeaderKey(strings.TrimSpace(k))
	switch canon {
	case "", "Content-Type", "Content-Length", "Content-Encoding", "Transfer-Encoding",
		"Connection", "Keep-Alive", "Proxy-Connection", "Upgrade", "Trailer", "Te",
		"Accept-Encoding":
		return true
	}
	return strings.HasPrefix(canon, "Grpc-") || strings.HasPrefix(canon, "Connect-")
}

func headersToMap(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	for k, vals := range h {
		if len(vals) == 0 || isHopByHopOrTransportHeader(k) {
			continue
		}
		var clean []string
		for _, raw := range vals {
			if v := cleanHeaderValue(raw); v != "" {
				clean = append(clean, v)
			}
		}
		if len(clean) > 0 {
			out[k] = strings.Join(clean, ", ")
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

func headersFromMap(m map[string]string) http.Header {
	if len(m) == 0 {
		return nil
	}
	h := make(http.Header, len(m))
	for k, v := range m {
		if strings.TrimSpace(k) != "" && !isHopByHopOrTransportHeader(k) {
			h.Set(k, v)
		}
	}
	return h
}

func recoverableToProto(rec *schema.RecoverableError, rawJSON []byte) *ucprpcv1.RecoverableError {
	if rec == nil {
		return nil
	}
	sanitized := transport.SanitizeRecoverableError(rec)
	if sanitized == nil {
		return nil
	}
	var raw []byte
	if len(bytes.TrimSpace(rawJSON)) > 0 {
		raw = append([]byte(nil), rawJSON...)
	} else if marshaled, err := json.Marshal(sanitized); err == nil {
		raw = marshaled
	}
	return &ucprpcv1.RecoverableError{
		Code:        sanitized.Code,
		Severity:    sanitized.Severity,
		Message:     sanitized.Message,
		Path:        sanitized.Path,
		Retryable:   sanitized.Retryable,
		ContinueUrl: sanitized.ContinueURL,
		RawJson:     raw,
	}
}

func recoverableFromProto(msg *ucprpcv1.RecoverableError, urlOpts discovery.URLValidationOptions) (*schema.RecoverableError, error) {
	if msg == nil {
		return nil, nil
	}
	var rec schema.RecoverableError
	if raw := bytes.TrimSpace(msg.GetRawJson()); len(raw) > 0 {
		if err := json.Unmarshal(raw, &rec); err != nil {
			return nil, fmt.Errorf("%w: decoding recoverable error raw_json: %w", transport.ErrInvalidResponse, err)
		}
	}
	if v := msg.GetCode(); v != "" {
		rec.Code = v
	}
	if v := msg.GetSeverity(); v != "" {
		rec.Severity = v
	}
	if v := msg.GetMessage(); v != "" {
		rec.Message = v
	}
	if v := msg.GetPath(); v != "" {
		rec.Path = v
	}
	if msg.GetRetryable() {
		rec.Retryable = true
	}
	if v := msg.GetContinueUrl(); v != "" {
		rec.ContinueURL = v
	}
	sanitized := transport.SanitizeRecoverableError(&rec)
	if sanitized.ContinueURL != "" {
		if _, err := transport.ValidateContinueURLWithOptions(sanitized.ContinueURL, urlOpts); err != nil {
			return nil, err
		}
	}
	return sanitized, nil
}

func requiresResourceID(op string) bool {
	switch op {
	case transport.OpLookupCatalogItem,
		transport.OpLookupLocation,
		transport.OpGetCart,
		transport.OpUpdateCart,
		transport.OpCancelCart,
		transport.OpGetCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout,
		transport.OpGetOrder,
		transport.OpUpdateOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

func isMutatingOp(op string) bool {
	switch op {
	case transport.OpCreateCart,
		transport.OpUpdateCart,
		transport.OpCancelCart,
		transport.OpCreateCheckout,
		transport.OpUpdateCheckout,
		transport.OpCompleteCheckout,
		transport.OpCancelCheckout,
		transport.OpUpdateOrder,
		transport.OpCancelOrder:
		return true
	default:
		return false
	}
}

func resolveIdempotencyKey(hdr http.Header, msgKey string) (string, error) {
	var hdrKey string
	if hdr != nil {
		for _, raw := range hdr.Values(headerIdempotencyKey) {
			trimmed := strings.TrimSpace(raw)
			if trimmed == "" {
				continue
			}
			if hdrKey != "" && hdrKey != trimmed {
				return "", fmt.Errorf("%w: conflicting Idempotency-Key headers", transport.ErrInvalidRequest)
			}
			hdrKey = trimmed
		}
	}
	msgTrimmed := strings.TrimSpace(msgKey)
	if msgTrimmed != "" && hdrKey != "" && msgTrimmed != hdrKey {
		return "", fmt.Errorf("%w: conflicting Idempotency-Key header and message field", transport.ErrInvalidRequest)
	}
	key := msgTrimmed
	if key == "" {
		key = hdrKey
	}
	if err := transport.ValidateIdempotencyKey(key); err != nil {
		return "", err
	}
	return key, nil
}

func cloneHeaderValues(src http.Header) http.Header {
	if len(src) == 0 {
		return make(http.Header)
	}
	return src.Clone()
}
