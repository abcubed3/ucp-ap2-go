package delegation_test

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ap2/delegation"
)

func TestDPCQueryBuilderAndPrivacyMinimization(t *testing.T) {
	t.Parallel()

	q, err := delegation.NewDPCQueryBuilder("cred_1").Build()
	if err != nil {
		t.Fatalf("Build(): %v", err)
	}
	if len(q.Credentials) != 1 || q.Credentials[0].Format != delegation.FormatDCSDJWT {
		t.Fatalf("unexpected DCQL credentials: %+v", q.Credentials)
	}
	if q.Credentials[0].Meta.VCTValues[0] != delegation.VCTEMVCoDPC {
		t.Fatalf("unexpected vct_values: %+v", q.Credentials[0].Meta.VCTValues)
	}

	// Reject raw PAN / CVV requests.
	_, err = delegation.NewDPCQueryBuilder("cred_pan").Claims([]string{"pan"}).Build()
	if !errors.Is(err, delegation.ErrPANDisallowed) {
		t.Fatalf("expected ErrPANDisallowed, got %v", err)
	}
	_, err = delegation.NewDPCQueryBuilder("cred_cvv").AddClaim("security_code").Build()
	if !errors.Is(err, delegation.ErrPANDisallowed) {
		t.Fatalf("expected ErrPANDisallowed on security_code, got %v", err)
	}
}

func TestOpenID4VPRequestBuilderValidation(t *testing.T) {
	t.Parallel()

	dcql, err := delegation.NewDPCQueryBuilder("dpc_1").Build()
	if err != nil {
		t.Fatalf("dcql build: %v", err)
	}

	req, err := delegation.NewDPCRequestBuilder().
		DCQLQuery(dcql).
		Build()
	if err != nil {
		t.Fatalf("DPCRequestBuilder.Build(): %v", err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatalf("MarshalJSON: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`"protocol":"openid4vp-v1-unsigned"`,
		`"data":{`,
		`"response_type":"vp_token"`,
		`"response_mode":"dc_api"`,
		`"vp_formats_supported":{`,
		`"dc+sd-jwt"`,
		`"sd-jwt_alg_values"`,
		`"kb-jwt_alg_values"`,
		`"com.emvco.dpc"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in marshaled OpenID4VP request: %s", want, s)
		}
	}
	for _, forbidden := range []string{
		`"request":`,
		`"vp_formats":`,
		`"client_id":`,
		`"client_id_scheme"`,
	} {
		if strings.Contains(s, forbidden) {
			t.Fatalf("unexpected %s in marshaled unsigned OpenID4VP request: %s", forbidden, s)
		}
	}

	// Verify top-level JSON structure unmarshals cleanly back into DPCRequest.
	var decoded delegation.DPCRequest
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal DPCRequest: %v", err)
	}
	if decoded.Protocol != delegation.ProtocolOpenID4VPUnsigned || decoded.Request.ResponseMode != delegation.ResponseModeDCAPI {
		t.Fatalf("unexpected decoded DPCRequest: %+v", decoded)
	}

	// Setting ClientID on openid4vp-v1-unsigned must fail validation.
	_, err = delegation.NewDPCRequestBuilder().
		ClientID("shopper.example").
		DCQLQuery(dcql).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for client_id on unsigned request, got %v", err)
	}
	reqWithClientID := req
	reqWithClientID.Request.ClientID = "shopper.example"
	if err := reqWithClientID.Validate(); !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected DPCRequest.Validate() ErrInvalidRequest for client_id on unsigned request, got %v", err)
	}

	// Deprecated ClientIDScheme is omitted when marshaling openid4vp-v1-unsigned requests.
	reqWithLegacyScheme, err := delegation.NewDPCRequestBuilder().
		ClientIDScheme(delegation.ClientIDSchemeX509SANDNS).
		DCQLQuery(dcql).
		Build()
	if err != nil {
		t.Fatalf("Build with deprecated ClientIDScheme: %v", err)
	}
	legacyRaw, err := json.Marshal(reqWithLegacyScheme)
	if err != nil {
		t.Fatalf("MarshalJSON with deprecated ClientIDScheme: %v", err)
	}
	if strings.Contains(string(legacyRaw), `"client_id_scheme"`) {
		t.Fatalf("expected client_id_scheme omitted on unsigned request: %s", string(legacyRaw))
	}

	// Low-entropy nonce must fail.
	_, err = delegation.NewDPCRequestBuilder().
		Nonce("short").
		DCQLQuery(dcql).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for short nonce, got %v", err)
	}

	// Empty vp_formats_supported alg list must fail.
	_, err = delegation.NewDPCRequestBuilder().
		DCQLQuery(dcql).
		VPAlgorithms(nil, []string{"ES256"}).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for empty sd-jwt_alg_values, got %v", err)
	}
}

func TestDCQLCredentialSetRequiredSemantics(t *testing.T) {
	t.Parallel()

	optSet := delegation.CredentialSetQuery{
		Options:  [][]string{{"cred_1"}},
		Required: false,
	}
	raw, err := json.Marshal(optSet)
	if err != nil {
		t.Fatalf("Marshal optional CredentialSetQuery: %v", err)
	}
	if !strings.Contains(string(raw), `"required":false`) {
		t.Fatalf("expected explicit \"required\":false in JSON, got %s", string(raw))
	}

	var decodedOpt delegation.CredentialSetQuery
	if err := json.Unmarshal(raw, &decodedOpt); err != nil {
		t.Fatalf("Unmarshal optional CredentialSetQuery: %v", err)
	}
	if decodedOpt.Required {
		t.Fatalf("expected decoded Required=false, got true")
	}

	// Omitted "required" must decode as true per OpenID4VP 1.0 Section 6.2.
	var decodedDefault delegation.CredentialSetQuery
	if err := json.Unmarshal([]byte(`{"options":[["cred_1"]]}`), &decodedDefault); err != nil {
		t.Fatalf("Unmarshal omitted required: %v", err)
	}
	if !decodedDefault.Required {
		t.Fatalf("expected omitted required to default to true, got false")
	}
	if len(decodedDefault.Options) != 1 || len(decodedDefault.Options[0]) != 1 || decodedDefault.Options[0][0] != "cred_1" {
		t.Fatalf("unexpected decoded options: %+v", decodedDefault.Options)
	}

	// Builder round-trip for optional credential set.
	q, err := delegation.NewDPCQueryBuilder("cred_1").
		AddCredentialSet(false, []string{"cred_1"}).
		Build()
	if err != nil {
		t.Fatalf("Build with optional credential set: %v", err)
	}
	qRaw, err := json.Marshal(q)
	if err != nil {
		t.Fatalf("Marshal DCQLQuery: %v", err)
	}
	if !strings.Contains(string(qRaw), `"required":false`) {
		t.Fatalf("expected \"required\":false in DCQLQuery JSON: %s", string(qRaw))
	}
}

func TestDCQLClaimPathElements(t *testing.T) {
	t.Parallel()

	q, err := delegation.NewDPCQueryBuilder("cred_1").
		AddClaimPath(
			delegation.ClaimPathString("addresses"),
			delegation.ClaimPathIndex(0),
			delegation.ClaimPathString("street_address"),
		).
		AddClaimPath(
			delegation.ClaimPathString("nationalities"),
			delegation.ClaimPathWildcard(),
		).
		Build()
	if err != nil {
		t.Fatalf("Build with typed ClaimPathElements: %v", err)
	}
	raw, err := json.Marshal(q)
	if err != nil {
		t.Fatalf("Marshal DCQLQuery: %v", err)
	}
	s := string(raw)
	for _, want := range []string{
		`{"path":["card_last_four"]}`,
		`{"path":["addresses",0,"street_address"]}`,
		`{"path":["nationalities",null]}`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in DCQLQuery JSON: %s", want, s)
		}
	}

	var decoded delegation.DCQLQuery
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatalf("Unmarshal DCQLQuery: %v", err)
	}
	if err := decoded.Validate(); err != nil {
		t.Fatalf("decoded DCQLQuery.Validate(): %v", err)
	}
	claims := decoded.Credentials[0].Claims
	if len(claims) != 5 {
		t.Fatalf("expected 5 claims, got %d", len(claims))
	}
	// String-only claim preserves Path []string compatibility.
	if len(claims[0].Path) != 1 || claims[0].Path[0] != "card_last_four" {
		t.Fatalf("expected backward-compatible Path on string-only claim, got %+v", claims[0].Path)
	}
	// Mixed path populates PathElements accurately.
	addrElems := claims[3].PathElements
	if len(addrElems) != 3 ||
		addrElems[0].Kind() != delegation.ClaimPathElementString || addrElems[0].Key() != "addresses" ||
		addrElems[1].Kind() != delegation.ClaimPathElementIndex || addrElems[1].Index() != 0 ||
		addrElems[2].Kind() != delegation.ClaimPathElementString || addrElems[2].Key() != "street_address" {
		t.Fatalf("unexpected decoded address PathElements: %+v", addrElems)
	}
	natElems := claims[4].PathElements
	if len(natElems) != 2 || !natElems[1].IsWildcard() {
		t.Fatalf("unexpected decoded wildcard PathElements: %+v", natElems)
	}

	// Negative index must fail Validate().
	_, err = delegation.NewDPCQueryBuilder("cred_neg").
		AddClaimPath(delegation.ClaimPathString("addresses"), delegation.ClaimPathIndex(-1)).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for negative index, got %v", err)
	}

	// Empty string segment must fail Validate().
	_, err = delegation.NewDPCQueryBuilder("cred_empty").
		AddClaimPath(delegation.ClaimPathString("")).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for empty string segment, got %v", err)
	}

	// Zero-value ClaimPathElement must fail Validate().
	_, err = delegation.NewDPCQueryBuilder("cred_zero").
		AddClaimPath(delegation.ClaimPathElement{}).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for zero ClaimPathElement, got %v", err)
	}

	// PAN / CVV segments inside PathElements must fail with ErrPANDisallowed.
	_, err = delegation.NewDPCQueryBuilder("cred_pan").
		AddClaimPath(delegation.ClaimPathString("cards"), delegation.ClaimPathIndex(0), delegation.ClaimPathString("pan")).
		Build()
	if !errors.Is(err, delegation.ErrPANDisallowed) {
		t.Fatalf("expected ErrPANDisallowed for pan in PathElements, got %v", err)
	}
	_, err = delegation.NewDPCQueryBuilder("cred_cvv").
		AddClaimPath(delegation.ClaimPathString("cards"), delegation.ClaimPathWildcard(), delegation.ClaimPathString("cvv")).
		Build()
	if !errors.Is(err, delegation.ErrPANDisallowed) {
		t.Fatalf("expected ErrPANDisallowed for cvv in PathElements, got %v", err)
	}

	// Negative index and float in JSON must fail UnmarshalJSON.
	for _, bad := range []string{
		`{"path":["addresses",-1]}`,
		`{"path":["addresses",1.5]}`,
		`{"path":["addresses",true]}`,
	} {
		var cq delegation.ClaimQuery
		if err := json.Unmarshal([]byte(bad), &cq); !errors.Is(err, delegation.ErrInvalidRequest) {
			t.Fatalf("expected ErrInvalidRequest unmarshaling %s, got %v", bad, err)
		}
	}
}
