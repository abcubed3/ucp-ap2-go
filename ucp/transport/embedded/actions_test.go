package embedded_test

import (
	"encoding/json"
	"errors"
	"testing"

	"github.com/abcubed3/ucp-ap2-go/ucp/discovery"
	"github.com/abcubed3/ucp-ap2-go/ucp/transport/embedded"
)

func TestActionHostSessionHandshakeAndUntrustedFrameHandling(t *testing.T) {
	t.Parallel()

	sess, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
		ActionID:              "act_3ds_1",
		ActionURL:             "https://acs.bank.example/challenge?tx=1",
		ExpectedVersion:       embedded.DefaultEmbeddedActionVersion,
		FrameID:               "frame_1",
		HandlerAllowedOrigins: []string{"https://method.bank.example"},
	})
	if err != nil {
		t.Fatalf("NewActionHostSession: %v", err)
	}
	if sess.State() != embedded.ActionStateMounting {
		t.Fatalf("initial state = %s, want mounting", sess.State())
	}

	readyPayload, err := embedded.EncodeRequest("req-1", embedded.MethodActionReady, embedded.ActionReadyParams{
		ID:      "act_3ds_1",
		Version: embedded.DefaultEmbeddedActionVersion,
	})
	if err != nil {
		t.Fatal(err)
	}

	// Untrusted sourceFrameID and untrusted origin must be silently dropped.
	if out, accepted, err := sess.HandleFrame("wrong_frame", "https://acs.bank.example", readyPayload); accepted || out != nil || err != nil {
		t.Fatalf("wrong frame source should be silently dropped: out=%s accepted=%v err=%v", out, accepted, err)
	}
	if out, accepted, err := sess.HandleFrame("frame_1", "https://evil.example", readyPayload); accepted || out != nil || err != nil {
		t.Fatalf("untrusted origin should be silently dropped: out=%s accepted=%v err=%v", out, accepted, err)
	}
	if sess.State() != embedded.ActionStateMounting {
		t.Fatalf("state changed on dropped frames: got %s", sess.State())
	}

	// Valid action.ready sends JSON-RPC 2.0 empty result and transitions to Active.
	out, accepted, err := sess.HandleFrame("frame_1", "https://acs.bank.example:443", readyPayload)
	if !accepted || err != nil {
		t.Fatalf("valid action.ready: accepted=%v err=%v", accepted, err)
	}
	var rpcResp embedded.Response
	if err := json.Unmarshal(out, &rpcResp); err != nil {
		t.Fatal(err)
	}
	if rpcResp.JSONRPC != "2.0" || string(rpcResp.ID) != `"req-1"` || string(rpcResp.Result) != `{}` || rpcResp.Error != nil {
		t.Fatalf("unexpected action.ready response: %s", out)
	}
	if sess.State() != embedded.ActionStateActive {
		t.Fatalf("state = %s, want active", sess.State())
	}

	// action.done with extra unmodeled fields succeeds and moves to reconciling_done.
	donePayload := []byte(`{"jsonrpc":"2.0","id":2,"method":"action.done","params":{"extra_field":"ignored_ok","cres":"abc"}}`)
	doneResp, accepted, err := sess.HandleFrame("frame_1", "https://method.bank.example", donePayload)
	if !accepted || err != nil || len(doneResp) == 0 {
		t.Fatalf("action.done failed: resp=%s accepted=%v err=%v", doneResp, accepted, err)
	}
	if sess.State() != embedded.ActionStateReconcilingDone {
		t.Fatalf("state = %s, want reconciling_done", sess.State())
	}
}

func TestActionHostSessionReadyMismatchUnmountsTerminally(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		id      string
		version string
	}{
		{name: "id_mismatch", id: "act_other", version: embedded.DefaultEmbeddedActionVersion},
		{name: "version_mismatch", id: "act_3ds_1", version: "2099-01-01"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			sess, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
				ActionID:  "act_3ds_1",
				ActionURL: "https://acs.bank.example/challenge",
				FrameID:   "frame_1",
			})
			if err != nil {
				t.Fatal(err)
			}
			badReady, _ := embedded.EncodeRequest("req-1", embedded.MethodActionReady, embedded.ActionReadyParams{
				ID:      tc.id,
				Version: tc.version,
			})
			out, accepted, err := sess.HandleFrame("frame_1", "https://acs.bank.example", badReady)
			if !accepted || !errors.Is(err, embedded.ErrActionHandshakeMismatch) || out != nil {
				t.Fatalf("expected ErrActionHandshakeMismatch without response: out=%s accepted=%v err=%v", out, accepted, err)
			}
			if !sess.ShouldUnmount() || sess.State() != embedded.ActionStateTerminated {
				t.Fatalf("expected terminal unmount state, got state=%s ShouldUnmount=%v", sess.State(), sess.ShouldUnmount())
			}

			// Further frames fail closed once terminated.
			validReady, _ := embedded.EncodeRequest("req-2", embedded.MethodActionReady, embedded.ActionReadyParams{
				ID:      "act_3ds_1",
				Version: embedded.DefaultEmbeddedActionVersion,
			})
			if _, _, err := sess.HandleFrame("frame_1", "https://acs.bank.example", validReady); err == nil {
				t.Fatal("expected error after terminal unmount")
			}
		})
	}
}

func TestActionHostSessionOpenSetErrorCodes(t *testing.T) {
	t.Parallel()

	sess, err := embedded.NewActionHostSession(embedded.ActionHostConfig{
		ActionID:  "act_ddc_1",
		ActionURL: "https://ddc.psp.example/collect",
		FrameID:   "frame_1",
	})
	if err != nil {
		t.Fatal(err)
	}

	errFrame := []byte(`{"jsonrpc":"2.0","method":"action.error","params":{"code":"custom_acs_vendor_timeout","message":"contact ops@buyer.example or card 4111111111111111"}}`)
	_, accepted, err := sess.HandleFrame("frame_1", "https://ddc.psp.example", errFrame)
	if !accepted || err != nil {
		t.Fatalf("action.error unexpected result: accepted=%v err=%v", accepted, err)
	}
	if sess.State() != embedded.ActionStateReconcilingError {
		t.Fatalf("state = %s, want reconciling_error", sess.State())
	}
	lastErr, ok := sess.LastError()
	if !ok || lastErr.Code != "custom_acs_vendor_timeout" {
		t.Fatalf("unexpected LastError: ok=%v err=%+v", ok, lastErr)
	}
	if embedded.ActionErrUnavailable != "action_unavailable" || embedded.ActionErrExpired != "action_expired" || embedded.ActionErrFailed != "action_failed" {
		t.Fatal("unexpected host-reserved action error constants")
	}
	if embedded.NativeBridgeGlobal != "EmbeddedActionProtocol" || embedded.NativeConsumerToken != "EmbeddedActionProtocolConsumer" {
		t.Fatal("unexpected native bridge constants")
	}
}

func TestBuildActionCSPFrameSrc(t *testing.T) {
	t.Parallel()

	csp, err := embedded.BuildActionCSPFrameSrc(
		[]string{
			"https://acs.bank.example:443/challenge?tx=1",
			"https://ddc.psp.example/collect",
		},
		[]string{
			"https://ACS.BANK.EXAMPLE",
			"https://cdn.psp.example:8443/static",
		},
	)
	if err != nil {
		t.Fatalf("BuildActionCSPFrameSrc: %v", err)
	}
	want := "frame-src https://acs.bank.example https://cdn.psp.example:8443 https://ddc.psp.example"
	if csp != want {
		t.Fatalf("CSP = %q, want %q", csp, want)
	}

	if _, err := embedded.BuildActionCSPFrameSrc([]string{"http://acs.example/c"}, nil); !errors.Is(err, discovery.ErrInsecureScheme) {
		t.Fatalf("non-HTTPS URL error = %v, want ErrInsecureScheme", err)
	}
	if _, err := embedded.BuildActionCSPFrameSrc(nil, []string{"https://user:pass@acs.example"}); !errors.Is(err, discovery.ErrUserinfoDisallowed) {
		t.Fatalf("userinfo URL error = %v, want ErrUserinfoDisallowed", err)
	}
	emptyCSP, err := embedded.BuildActionCSPFrameSrc(nil, nil)
	if err != nil || emptyCSP != "frame-src 'none'" {
		t.Fatalf("empty CSP = %q, err=%v", emptyCSP, err)
	}
}
