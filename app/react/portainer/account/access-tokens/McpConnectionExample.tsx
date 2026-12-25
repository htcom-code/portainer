import { baseHref } from '@/portainer/helpers/pathHelper';
import { useIsPureAdmin } from '@/react/hooks/useUser';
import { useSettings } from '@/react/portainer/settings/queries';

import { Code } from '@@/Code';
import { FormSectionTitle } from '@@/form-components/FormSectionTitle';
import { TextTip } from '@@/Tip/TextTip';

/** Stands in for the token wherever the token itself must not be shown. */
export const tokenPlaceholder = '<your-access-token>';

/**
 * The address of the MCP endpoint of this Portainer instance: below the
 * public URL when one is configured, otherwise below the address this page
 * is served from.
 */
export function mcpEndpointUrl(
  publicUrl = '',
  origin: string = window.location.origin,
  basePath: string = baseHref()
) {
  const configured = publicUrl.trim().replace(/\/+$/, '');
  if (configured) {
    return `${configured}/api/mcp`;
  }

  return new URL('api/mcp', new URL(basePath || '/', origin)).toString();
}

/**
 * The address of the MCP endpoint for the current user. Only an
 * administrator can read the configured public URL. Anyone else gets the
 * address of the page, which is the public URL for a browser that came
 * through it.
 */
export function useMcpEndpointUrl() {
  const isAdmin = useIsPureAdmin();
  const publicUrlQuery = useSettings(
    (settings) => settings.PublicURL || '',
    isAdmin
  );

  return mcpEndpointUrl(isAdmin ? publicUrlQuery.data : '');
}

export function buildMcpExamples(url: string, token: string) {
  return {
    claudeCode: `claude mcp add --transport http portainer ${url} --header "X-API-KEY: ${token}"`,
    headers: `URL: ${url}\nX-API-KEY: ${token}`,
  };
}

interface Props {
  /**
   * The token to put into the example. Only the screen that shows a new
   * token anyway passes it; everywhere else the example has a placeholder.
   */
  apiKey?: string;
}

export function McpConnectionExample({ apiKey }: Props) {
  const url = useMcpEndpointUrl();
  const examples = buildMcpExamples(url, apiKey || tokenPlaceholder);

  return (
    <div data-cy="mcp-connection-example">
      <FormSectionTitle>Connect an MCP client</FormSectionTitle>
      <TextTip color="blue">
        An access token also connects an MCP client, such as Claude Code, to
        this Portainer instance, when an administrator has enabled the MCP
        endpoint. Prefer a read-only token with an expiry for it.
        {!apiKey &&
          ` Replace ${tokenPlaceholder} with a token; it is only shown once, when it is created.`}
      </TextTip>
      <div className="pt-3">
        <p className="mb-1">Claude Code</p>
        <Code showCopyButton>{examples.claudeCode}</Code>
      </div>
      <div className="pt-3">
        <p className="mb-1">Any other client: the address and one header</p>
        <Code showCopyButton>{examples.headers}</Code>
      </div>
    </div>
  );
}
