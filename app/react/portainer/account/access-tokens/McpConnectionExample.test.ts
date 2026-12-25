import {
  buildMcpExamples,
  mcpEndpointUrl,
  tokenPlaceholder,
} from './McpConnectionExample';

describe('mcpEndpointUrl', () => {
  it('is below the address the page is served from', () => {
    expect(mcpEndpointUrl('', 'https://portainer.example.com', '/')).toBe(
      'https://portainer.example.com/api/mcp'
    );
  });

  it('keeps the base path of a sub-path install', () => {
    expect(mcpEndpointUrl('', 'https://example.com:9443', '/portainer/')).toBe(
      'https://example.com:9443/portainer/api/mcp'
    );
  });

  it('is below the public URL when one is configured', () => {
    expect(
      mcpEndpointUrl(
        'https://gateway.example.com/portainer',
        'http://10.0.0.5:9000',
        '/'
      )
    ).toBe('https://gateway.example.com/portainer/api/mcp');
  });

  it('accepts a public URL with a trailing slash', () => {
    expect(
      mcpEndpointUrl(
        'https://gateway.example.com/',
        'http://10.0.0.5:9000',
        '/'
      )
    ).toBe('https://gateway.example.com/api/mcp');
  });
});

describe('buildMcpExamples', () => {
  it('builds the Claude Code command and the header pair', () => {
    const examples = buildMcpExamples(
      'https://portainer.example.com/api/mcp',
      tokenPlaceholder
    );

    expect(examples.claudeCode).toBe(
      'claude mcp add --transport http portainer https://portainer.example.com/api/mcp --header "X-API-KEY: <your-access-token>"'
    );
    expect(examples.headers).toBe(
      'URL: https://portainer.example.com/api/mcp\nX-API-KEY: <your-access-token>'
    );
  });
});
