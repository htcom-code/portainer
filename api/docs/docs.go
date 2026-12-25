// Package docs embeds the API specification that is generated from the
// handler annotations, so that the server can describe its own API at run
// time.
package docs

import _ "embed"

// OpenAPI is the OpenAPI 3 document of the Portainer API (openapi.yaml).
//
//go:embed openapi.yaml
var OpenAPI []byte
