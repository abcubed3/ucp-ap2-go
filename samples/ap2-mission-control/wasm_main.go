//go:build js && wasm

package main

import (
	"context"
	"encoding/json"
	"syscall/js"

	"github.com/abcubed3/ucp-ap2-go/samples/internal/demo"
)

func main() {
	bus := demo.NewEventBus(256)
	studio, err := NewStudio(bus)
	if err != nil {
		js.Global().Get("console").Call("error", "ap2-mission-control wasm init failed:", err.Error())
		opts := js.Global().Get("Object").New()
		opts.Set("detail", map[string]any{"message": err.Error()})
		ev := js.Global().Get("CustomEvent").New("ap2-wasm-error", opts)
		js.Global().Call("dispatchEvent", ev)
		return
	}
	studio.SetLLMMode("wasm")

	var eventCallback js.Value
	bus.AddListener(func(ev demo.ProtocolEvent) {
		if !eventCallback.Truthy() {
			return
		}
		if raw, mErr := json.Marshal(ev); mErr == nil {
			eventCallback.Invoke(string(raw))
		}
	})

	bridge := js.Global().Get("Object").New()
	bridge.Set("getState", promiseFunc(func(_ []js.Value) (any, error) {
		return studio.Snapshot(), nil
	}))
	bridge.Set("chat", promiseFunc(func(args []js.Value) (any, error) {
		msg := ""
		if len(args) > 0 {
			msg = args[0].String()
		}
		return RunLocalChat(context.Background(), studio, msg)
	}))
	bridge.Set("updateWallet", promiseFunc(func(args []js.Value) (any, error) {
		var req struct {
			Mode        string `json:"mode"`
			BudgetCents int64  `json:"budget_cents"`
			Delegate    bool   `json:"delegate"`
		}
		if len(args) > 0 {
			if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
				return nil, err
			}
		}
		studio.UpdateWallet(req.Mode, req.BudgetCents)
		if req.Delegate {
			if _, err := studio.EnsureDelegation(context.Background()); err != nil {
				return nil, err
			}
		}
		return studio.Snapshot(), nil
	}))
	bridge.Set("updateChaos", promiseFunc(func(args []js.Value) (any, error) {
		var cfg ChaosConfig
		if len(args) > 0 {
			if err := json.Unmarshal([]byte(args[0].String()), &cfg); err != nil {
				return nil, err
			}
		}
		studio.UpdateChaos(cfg)
		return studio.Snapshot(), nil
	}))
	bridge.Set("submitOTP", promiseFunc(func(args []js.Value) (any, error) {
		code := ""
		if len(args) > 0 {
			code = args[0].String()
		}
		res, err := studio.SubmitOTP(context.Background(), code)
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": res, "state": studio.Snapshot()}, nil
	}))
	bridge.Set("replay", promiseFunc(func(_ []js.Value) (any, error) {
		res, err := studio.ReplayLastMandate(context.Background())
		if err != nil {
			return nil, err
		}
		return map[string]any{"result": res, "state": studio.Snapshot()}, nil
	}))
	bridge.Set("dispute", promiseFunc(func(_ []js.Value) (any, error) {
		rep, err := studio.RunDisputeAudit(context.Background())
		if err != nil {
			return nil, err
		}
		return map[string]any{"report": rep, "state": studio.Snapshot()}, nil
	}))
	bridge.Set("reset", promiseFunc(func(_ []js.Value) (any, error) {
		if err := studio.Reset(); err != nil {
			return nil, err
		}
		return studio.Snapshot(), nil
	}))
	bridge.Set("onEvent", js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) > 0 && args[0].Type() == js.TypeFunction {
			eventCallback = args[0]
			for _, ev := range bus.History() {
				if raw, mErr := json.Marshal(ev); mErr == nil {
					eventCallback.Invoke(string(raw))
				}
			}
		}
		return nil
	}))

	js.Global().Set("ap2WasmBridge", bridge)
	ev := js.Global().Get("CustomEvent").New("ap2-wasm-ready")
	js.Global().Call("dispatchEvent", ev)

	select {}
}

func promiseFunc(fn func(args []js.Value) (any, error)) js.Func {
	return js.FuncOf(func(_ js.Value, args []js.Value) any {
		copied := make([]js.Value, len(args))
		copy(copied, args)
		var handler js.Func
		handler = js.FuncOf(func(_ js.Value, pArgs []js.Value) any {
			resolve, reject := pArgs[0], pArgs[1]
			go func() {
				defer handler.Release()
				val, err := fn(copied)
				if err != nil {
					reject.Invoke(js.Global().Get("Error").New(err.Error()))
					return
				}
				raw, mErr := json.Marshal(val)
				if mErr != nil {
					reject.Invoke(js.Global().Get("Error").New(mErr.Error()))
					return
				}
				resolve.Invoke(string(raw))
			}()
			return nil
		})
		return js.Global().Get("Promise").New(handler)
	})
}
