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
	hunter, err := NewInMemoryDealHunter(bus)
	if err != nil {
		js.Global().Get("console").Call("error", "ucp-deal-hunter wasm init failed:", err.Error())
		opts := js.Global().Get("Object").New()
		opts.Set("detail", map[string]any{"message": err.Error()})
		ev := js.Global().Get("CustomEvent").New("ucp-wasm-error", opts)
		js.Global().Call("dispatchEvent", ev)
		return
	}
	hunter.SetLLMMode("wasm")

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
		return hunter.Snapshot(), nil
	}))
	bridge.Set("chat", promiseFunc(func(args []js.Value) (any, error) {
		msg := ""
		if len(args) > 0 {
			msg = args[0].String()
		}
		return RunLocalChat(context.Background(), hunter, msg)
	}))
	bridge.Set("updateBudget", promiseFunc(func(args []js.Value) (any, error) {
		var req struct {
			LimitCents   int64 `json:"limit_cents"`
			ApplyPromo   *bool `json:"apply_promo"`
			ApplyLoyalty *bool `json:"apply_loyalty"`
		}
		if len(args) > 0 {
			if err := json.Unmarshal([]byte(args[0].String()), &req); err != nil {
				return nil, err
			}
		}
		hunter.UpdateBudget(req.LimitCents, req.ApplyPromo, req.ApplyLoyalty)
		return hunter.Snapshot(), nil
	}))
	bridge.Set("discover", promiseFunc(func(_ []js.Value) (any, error) {
		if _, err := hunter.DiscoverAll(context.Background()); err != nil {
			return nil, err
		}
		return hunter.Snapshot(), nil
	}))
	bridge.Set("reset", promiseFunc(func(_ []js.Value) (any, error) {
		hunter.Reset()
		return hunter.Snapshot(), nil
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

	js.Global().Set("ucpWasmBridge", bridge)
	ev := js.Global().Get("CustomEvent").New("ucp-wasm-ready")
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
