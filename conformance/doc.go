// Package conformance hosts the containerized four-target upstream UCP,
// Flower Shop samples, ucp-schema, and AP2 conformance test suite powered by
// testcontainers-go.
//
// This module is intentionally unpublished and excluded from the root go.work
// workspace so testcontainers-go and Docker/Moby dependencies do not affect the
// published SDK modules. Run it with:
//
//	cd conformance && GOWORK=off go test -v -count=1 -timeout=20m ./...
//
// Set SKIP_DOCKER_CONFORMANCE=1 locally when Docker is unavailable to run only
// lockfile/fixture validation and the offline Go golden conformance suites.
package conformance
