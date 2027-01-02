import { McpOAuthClient, McpOAuthSettings } from '../types';

/** The hosts whose client documents are fetched when the setting was never saved */
export const defaultDocumentHosts = ['claude.ai', 'vscode.dev'];

export interface McpOAuthClientValues {
  id: string;
  name: string;
  /** One redirect URI per line */
  redirectUris: string;
}

export interface McpOAuthFormValues {
  enabled: boolean;
  /** One host per line */
  documentHosts: string;
  clients: McpOAuthClientValues[];
}

export function toOAuthFormValues(
  settings: McpOAuthSettings | undefined
): McpOAuthFormValues {
  return {
    enabled: !!settings?.Enabled,
    documentHosts: (settings?.ClientDocumentHosts ?? defaultDocumentHosts).join(
      '\n'
    ),
    clients: (settings?.Clients || []).map((client) => ({
      id: client.ID,
      name: client.Name,
      redirectUris: (client.RedirectURIs || []).join('\n'),
    })),
  };
}

export function lines(text: string) {
  return text
    .split(/[\n,]/)
    .map((line) => line.trim())
    .filter((line) => line !== '');
}

export function toOAuthPayload(values: McpOAuthFormValues) {
  const clients: McpOAuthClient[] = values.clients.map((client) => ({
    ID: client.id.trim(),
    Name: client.name.trim(),
    RedirectURIs: lines(client.redirectUris),
  }));

  return {
    MCPSettings: {
      OAuth: {
        Enabled: values.enabled,
        // An empty list is sent as such: it means that no document is fetched
        ClientDocumentHosts: lines(values.documentHosts).map((host) =>
          host.toLowerCase()
        ),
        Clients: clients,
      },
    },
  };
}

/**
 * Whether the authorization server can be served at the public URL: https, or http on this computer
 * for a trial. The server applies the same rule when the setting is saved.
 */
export function isUsablePublicUrl(publicUrl: string) {
  try {
    const url = new URL(publicUrl);
    const loopback =
      url.hostname === 'localhost' ||
      url.hostname === '[::1]' ||
      /^127(\.\d{1,3}){3}$/.test(url.hostname);

    return url.protocol === 'https:' || (url.protocol === 'http:' && loopback);
  } catch {
    return false;
  }
}

function isLoopbackRedirect(url: URL) {
  return (
    url.protocol === 'http:' &&
    (url.hostname === 'localhost' ||
      url.hostname === '[::1]' ||
      /^127(\.\d{1,3}){3}$/.test(url.hostname))
  );
}

export function redirectUriError(value: string) {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return `${value} is not an address.`;
  }

  if (url.protocol !== 'https:' && !isLoopbackRedirect(url)) {
    return `${value} must start with https://, or with http:// on localhost.`;
  }

  if (value.includes('#') || value.includes('*') || url.username !== '') {
    return `${value} must not hold a fragment, a wildcard or credentials.`;
  }

  return '';
}

const hostPattern =
  /^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9-]*[a-z][a-z0-9-]*$/;

/** The first problem of the form, or an empty string. The server checks the same rules again. */
export function validateOAuth(values: McpOAuthFormValues) {
  const invalidHost = lines(values.documentHosts).find(
    (host) => !hostPattern.test(host.toLowerCase())
  );
  if (invalidHost) {
    return `${invalidHost} is not a host name. Give the name only, without https://, port or path.`;
  }

  const seen = new Set<string>();

  for (let i = 0; i < values.clients.length; i += 1) {
    const client = values.clients[i];
    const id = client.id.trim();
    const label = id || `Client ${i + 1}`;

    if (!id) {
      return `${label} needs a client ID.`;
    }

    if (/\s/.test(id) || id.includes('://')) {
      return `${label}: the client ID must not hold spaces and must not be an address (an address means a client document).`;
    }

    if (seen.has(id)) {
      return `${label} is registered twice.`;
    }
    seen.add(id);

    if (!client.name.trim()) {
      return `${label} needs a name. It is shown to users when they connect.`;
    }

    const uris = lines(client.redirectUris);
    if (uris.length === 0) {
      return `${label} needs at least one redirect URI.`;
    }

    const problem = uris.map(redirectUriError).find((error) => error !== '');
    if (problem) {
      return `${label}: ${problem}`;
    }
  }

  return '';
}

/**
 * What is being turned on that widens who can reach the MCP endpoint, and how: each is confirmed
 * before it is saved, like the switches of the endpoint itself.
 */
export function riskyOAuthChanges(
  before: McpOAuthFormValues,
  after: McpOAuthFormValues
) {
  const changes: string[] = [];

  if (!before.enabled && after.enabled) {
    changes.push(
      'Sign-in with OAuth: every user will be able to connect an MCP client by signing in and confirming, without an access token. The client then acts for that user.'
    );
  }

  const known = lines(before.documentHosts).map((host) => host.toLowerCase());
  const added = lines(after.documentHosts)
    .map((host) => host.toLowerCase())
    .filter((host) => !known.includes(host));
  if (added.length > 0) {
    changes.push(
      `Hosts of client documents: Portainer will fetch documents from ${added.join(
        ', '
      )}, and anyone who can publish a document there can present a client to your users.`
    );
  }

  const registered = before.clients.map((client) => client.id.trim());
  const newClients = after.clients
    .map((client) => client.id.trim())
    .filter((id) => !registered.includes(id));
  if (newClients.length > 0) {
    changes.push(
      `Registered clients: ${newClients.join(
        ', '
      )} will be accepted with the redirect URIs you entered.`
    );
  }

  // A redirect URI decides where authorization codes are sent
  after.clients.forEach((client) => {
    const id = client.id.trim();
    const stored = before.clients.find((other) => other.id.trim() === id);
    if (!stored) {
      return;
    }

    const knownUris = lines(stored.redirectUris);
    const addedUris = lines(client.redirectUris).filter(
      (uri) => !knownUris.includes(uri)
    );
    if (addedUris.length > 0) {
      changes.push(
        `Redirect URIs of ${id}: users who connect this client will also be sent to ${addedUris.join(
          ', '
        )}, and whoever answers there receives the authorization.`
      );
    }
  });

  return changes;
}
