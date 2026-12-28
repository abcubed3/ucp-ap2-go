package a2agrpc_test

import (
	"testing"

	"google.golang.org/protobuf/types/known/structpb"

	"github.com/abcubed3/ucp-ap2-go/connect/a2agrpc"
	"github.com/abcubed3/ucp-ap2-go/connect/gen/a2av1"
)

func FuzzProtoToPart(f *testing.F) {
	f.Add("hello", "a2a.ucp.checkout", []byte(`{"id":"chk_1","amount":100}`), true)
	f.Add("", "a2a.ucp.checkout", []byte(`{"amount":100,"amount":999}`), false)
	f.Add("", "k", []byte(`   `), false)
	f.Add("", "k", []byte(`{invalid`), false)

	f.Fuzz(func(_ *testing.T, text, key string, raw []byte, includeStruct bool) {
		p := &a2av1.Part{}
		if key != "" || len(raw) > 0 {
			if len(raw) > 0 {
				p.RawJson = map[string][]byte{key: raw}
			}
			if includeStruct && key != "" {
				if st, err := structpb.NewStruct(map[string]any{key: map[string]any{"id": "chk_1", "amount": float64(100)}}); err == nil {
					p.Content = &a2av1.Part_Data{Data: structpb.NewStructValue(st)}
				}
			}
		} else if text != "" {
			p.Content = &a2av1.Part_Text{Text: text}
		}
		_, _ = a2agrpc.ProtoToPart(p)
	})
}
