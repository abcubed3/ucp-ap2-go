package google

import (
	"strings"
	"testing"
)

func TestSecurityRiskSignalsAndNGINXHardening(t *testing.T) {
	rs := ParseRiskSignals(map[string]any{
		SignalGoogleIPAddress:        "not-an-ip",
		SignalGoogleViewportWidthPx:  float64(-100),
		SignalGoogleViewportHeightPx: float64(720),
		SignalUserAgent:              "Mozilla/5.0\r\nX-Injected: 1",
	})
	if rs.IPAddress != "" {
		t.Fatalf("invalid IP leaked: %q", rs.IPAddress)
	}
	if rs.ViewportWidthPx != 0 || rs.ViewportHeightPx != 720 {
		t.Fatalf("unexpected viewport: %dx%d", rs.ViewportWidthPx, rs.ViewportHeightPx)
	}
	if rs.UserAgent != "" {
		t.Fatalf("control-char UserAgent leaked: %q", rs.UserAgent)
	}

	conf, err := GenerateNGINXMTLSConfig(NGINXMTLSConfig{
		ServerName:   "merchant.example",
		SSLCertPath:  "/etc/ssl/cert.pem",
		SSLKeyPath:   "/etc/ssl/key.pem",
		ClientCAPath: "/etc/ssl/ca.pem",
		UpstreamURL:  "http://127.0.0.1:8080",
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(conf, `X-SSL-Client-Verify ""`) || !strings.Contains(conf, "return 404;") {
		t.Fatalf("NGINX config missing header strip or default-deny:\n%s", conf)
	}
}
