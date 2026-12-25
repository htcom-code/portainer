package mcpoauth_test

import (
	"os"
	"testing"

	"github.com/portainer/portainer/pkg/fips"
)

func TestMain(m *testing.M) {
	// The document fetcher builds its TLS configuration as the server does.
	fips.InitFIPS(false)

	os.Exit(m.Run())
}
