package mcpoauth

// ServerMetadata is the authorization server metadata (RFC 8414).
type ServerMetadata struct {
	Issuer                            string   `json:"issuer"`
	AuthorizationEndpoint             string   `json:"authorization_endpoint"`
	TokenEndpoint                     string   `json:"token_endpoint"`
	RevocationEndpoint                string   `json:"revocation_endpoint"`
	ResponseTypesSupported            []string `json:"response_types_supported"`
	ResponseModesSupported            []string `json:"response_modes_supported"`
	GrantTypesSupported               []string `json:"grant_types_supported"`
	CodeChallengeMethodsSupported     []string `json:"code_challenge_methods_supported"`
	TokenEndpointAuthMethodsSupported []string `json:"token_endpoint_auth_methods_supported"`
	RevocationEndpointAuthMethods     []string `json:"revocation_endpoint_auth_methods_supported"`
	ScopesSupported                   []string `json:"scopes_supported"`
	// ClientIDMetadataDocumentSupported tells clients that they can present
	// the address of their metadata document as client ID.
	ClientIDMetadataDocumentSupported bool `json:"client_id_metadata_document_supported"`
	// AuthorizationResponseIssParameterSupported announces RFC 9207.
	AuthorizationResponseIssParameterSupported bool `json:"authorization_response_iss_parameter_supported"`
}

// ResourceMetadata is the protected resource metadata of the MCP endpoint
// (RFC 9728).
type ResourceMetadata struct {
	Resource               string   `json:"resource"`
	AuthorizationServers   []string `json:"authorization_servers"`
	ScopesSupported        []string `json:"scopes_supported"`
	BearerMethodsSupported []string `json:"bearer_methods_supported"`
	ResourceName           string   `json:"resource_name"`
}

// ServerMetadata returns the document clients discover the server with.
// There is no registration endpoint: clients are known by their metadata
// document or registered by an administrator.
func (c Config) ServerMetadata() ServerMetadata {
	return ServerMetadata{
		Issuer:                                     c.Issuer,
		AuthorizationEndpoint:                      c.Endpoint("authorize"),
		TokenEndpoint:                              c.Endpoint("token"),
		RevocationEndpoint:                         c.Endpoint("revoke"),
		ResponseTypesSupported:                     []string{"code"},
		ResponseModesSupported:                     []string{"query"},
		GrantTypesSupported:                        []string{"authorization_code", "refresh_token"},
		CodeChallengeMethodsSupported:              []string{"S256"},
		TokenEndpointAuthMethodsSupported:          []string{"none"},
		RevocationEndpointAuthMethods:              []string{"none"},
		ScopesSupported:                            []string{ScopeRead, ScopeWrite, ScopeOffline},
		ClientIDMetadataDocumentSupported:          len(c.DocumentHosts) > 0,
		AuthorizationResponseIssParameterSupported: true,
	}
}

// ResourceMetadata returns the document that names the authorization server
// of the MCP endpoint. offline_access is left out on purpose: the scopes
// listed here are the ones the resource understands.
func (c Config) ResourceMetadata() ResourceMetadata {
	return ResourceMetadata{
		Resource:               c.Resource,
		AuthorizationServers:   []string{c.Issuer},
		ScopesSupported:        []string{ScopeRead, ScopeWrite},
		BearerMethodsSupported: []string{"header"},
		ResourceName:           "Portainer",
	}
}

// Challenge returns the WWW-Authenticate value the MCP endpoint answers
// with when a request carries no valid token.
func (c Config) Challenge(errorCode string) string {
	challenge := `Bearer resource_metadata="` + c.ResourceMetadataURL() + `", scope="` + ScopeRead + " " + ScopeWrite + `"`
	if errorCode != "" {
		challenge += `, error="` + errorCode + `"`
	}

	return challenge
}
