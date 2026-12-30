//go:build js && wasm

package main

func (s *Studio) startMerchantDiscoveryServer() error {
	// Browser WASM runs all 4 roles fully in-memory with zero TCP sockets.
	s.merchantBaseURL = "https://" + mcMerchantID
	return nil
}
