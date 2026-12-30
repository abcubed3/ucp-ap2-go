# AP2 Mission Control (Option 1)

Interactive 4-role **AP2 `v0.2` + UCP `2026-08-25`** studio powered by **Google ADK for Go** (`google.golang.org/adk/v2`).

## Run Locally

```sh
cd samples
GOWORK=off go run ./ap2-mission-control
# Open http://127.0.0.1:8091
```

Pass `-mock-llm` to stay in offline deterministic mode when `GEMINI_API_KEY` is set, or run via `task sample:ap2`.

## What to Try

1. **Happy Path (Autonomous + Selective Disclosure)**: Click **Buy Pour-Over Set ($145)**, then open **Privacy Diff** to verify `Hidden Vault Boutique` and `card_hidden_9999` are redacted as `{"...": "<sha256-digest>"}`.
2. **Over-Budget Rejection & Direct Escalation**: Click **Try Camera ($260 Over Cap)** to trigger `agent.EscalationRequiredError` + a signed `unresolved_constraint` Rejection Receipt, then click **Escalate Direct** to approve with Human-Present Direct mandates.
3. **Chaos Toggles**: Toggle **Tamper Price (+$99)** (fails closed on digest binding) or **Require OTP Step-Up** (processor pauses until `482910` is entered).
4. **Replay Attack**: After settling, click **Replay Last Mandate** to see `RedemptionGuard` block double redemption (`409 Conflict`).
5. **Dispute Audit**: Click **Run 5-Step Dispute Audit** to execute `verify.VerifyDispute` across all 4 signed artifacts.

## Embedding in `sites/ap2`

Once deployed (e.g. to Cloud Run honoring `PORT`):

```html
<iframe
  id="ap2-mission-control-frame"
  src="https://<your-cloud-run-url>/?embed=1"
  title="AP2 Mission Control Interactive Demo"
  style="width:100%;min-height:820px;border:0;border-radius:6px;"
  loading="lazy"
></iframe>
<script>
  window.addEventListener("message", (ev) => {
    if (ev.data?.type === "ucp-ap2-demo-resize" && ev.data.sample === "ap2-mission-control") {
      document.getElementById("ap2-mission-control-frame").style.height = ev.data.height + "px";
    }
  });
</script>
```
