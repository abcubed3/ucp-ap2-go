//go:build !js

package main

import (
	"fmt"
	"net"
	"net/http"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
	"ucp.abcubed3.dev/discovery"
	"ucp.abcubed3.dev/schema"
	"ucp.abcubed3.dev/signing"
)

func (s *Studio) startMerchantDiscoveryServer() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return fmt.Errorf("listen loopback merchant: %w", err)
	}
	baseURL := "http://" + ln.Addr().String()
	s.merchantBaseURL = baseURL

	merchSigJWK, err := signing.ECDSAPublicKeyToJWK("merch-p256-k1", &s.merchantPriv.PublicKey)
	if err != nil {
		_ = ln.Close()
		return err
	}
	profile := buildMerchantProfile(baseURL, merchSigJWK)

	discHandler, err := discovery.NewHandler(discovery.HandlerConfig{
		Profile:               profile,
		AllowInsecureLoopback: true,
	})
	if err != nil {
		_ = ln.Close()
		return err
	}

	mux := http.NewServeMux()
	mux.Handle("/.well-known/ucp", discHandler)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		demo.WriteJSON(w, http.StatusOK, map[string]string{"status": "ok", "merchant": mcMerchantID})
	})
	srv := demo.NewHTTPServer(ln.Addr().String(), mux)
	s.merchantServer = srv
	go func() {
		_ = srv.Serve(ln)
	}()
	return nil
}

func buildMerchantProfile(baseURL string, merchSigJWK schema.SigningKey) *schema.Profile {
	return &schema.Profile{
		UCP: schema.ProfileUCPMeta{
			Version: schema.SpecVersion,
			Services: map[string][]schema.ServiceBinding{
				"dev.ucp.shopping": {{
					Version:   schema.SpecVersion,
					Transport: "rest",
					Spec:      "https://ucp.dev/specification/overview",
					Schema:    "https://ucp.dev/services/shopping/rest.openapi.json",
					Endpoint:  baseURL + "/ucp",
				}},
			},
			Capabilities: map[string][]schema.CapabilityEntry{
				"dev.ucp.shopping.checkout": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/checkout",
					Schema:  "https://ucp.dev/schemas/shopping/checkout.json",
				}},
				"dev.ucp.shopping.ap2_mandate": {{
					Version: schema.SpecVersion,
					Spec:    "https://ucp.dev/specification/ap2-mandates",
					Schema:  "https://ucp.dev/schemas/shopping/ap2_mandate.json",
					Extends: []string{"dev.ucp.shopping.checkout"},
				}},
			},
			PaymentHandlers: map[string][]schema.PaymentHandlerEntry{
				"com.vaultpay.ap2": {{
					ID:      "vaultpay_ap2",
					Version: schema.SpecVersion,
					Spec:    "https://vaultpay.com/specs/ap2",
					Schema:  "https://vaultpay.com/schemas/ap2.json",
				}},
			},
		},
		Keys: []schema.SigningKey{merchSigJWK},
	}
}
