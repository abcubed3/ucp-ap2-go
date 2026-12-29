// Package gen hosts protobuf code generation directives for the connect module.
package gen

//go:generate protoc -I../proto --go_out=. --go_opt=module=ucp.abcubed3.dev/connect/gen ../proto/a2a/v1/a2a.proto ../proto/ucp/rpc/v1/commerce.proto
