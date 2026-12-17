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
		ClientID("shopper.example").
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
		`"response_type":"vp_token"`,
		`"response_mode":"dc_api"`,
		`"client_id_scheme":"x509_san_dns"`,
		`"dc+sd-jwt"`,
		`"sd-jwt_alg_values"`,
		`"kb-jwt_alg_values"`,
		`"com.emvco.dpc"`,
	} {
		if !strings.Contains(s, want) {
			t.Fatalf("expected %s in marshaled OpenID4VP request: %s", want, s)
		}
	}

	// Low-entropy nonce must fail.
	_, err = delegation.NewDPCRequestBuilder().
		Nonce("short").
		DCQLQuery(dcql).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for short nonce, got %v", err)
	}

	// Empty vp_formats alg list must fail.
	_, err = delegation.NewDPCRequestBuilder().
		DCQLQuery(dcql).
		VPAlgorithms(nil, []string{"ES256"}).
		Build()
	if !errors.Is(err, delegation.ErrInvalidRequest) {
		t.Fatalf("expected ErrInvalidRequest for empty sd-jwt_alg_values, got %v", err)
	}
}
