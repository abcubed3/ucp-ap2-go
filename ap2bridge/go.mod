module github.com/abcubed3/ucp-ap2-go/ap2bridge

go 1.27

require (
	github.com/abcubed3/ucp-ap2-go/ap2 v0.0.0
	github.com/abcubed3/ucp-ap2-go/ucp v0.0.0
)

replace (
	github.com/abcubed3/ucp-ap2-go/ap2 => ../ap2
	github.com/abcubed3/ucp-ap2-go/ucp => ../ucp
)
