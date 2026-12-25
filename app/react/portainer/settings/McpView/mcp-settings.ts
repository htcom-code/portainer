import { McpSettings } from '../types';

export interface McpFormValues {
  enabled: boolean;
  allowWrites: boolean;
  enableProxy: boolean;
  exposeSecretValues: boolean;
  guidance: boolean;
  profiles: string[];
}

export const defaultProfiles = ['BASE', 'DOCKER', 'KUBERNETES', 'GITOPS'];

export const profileOptions = [
  {
    value: 'BASE',
    label: 'Base',
    description: 'System status, settings and the message of the day.',
  },
  {
    value: 'DOCKER',
    label: 'Docker',
    description: 'Docker environments, stacks and GitOps sources.',
  },
  {
    value: 'KUBERNETES',
    label: 'Kubernetes',
    description: 'Kubernetes resources, Helm, stacks and GitOps sources.',
  },
  {
    value: 'GITOPS',
    label: 'GitOps',
    description: 'GitOps sources and workflows.',
  },
  {
    value: 'EDGE',
    label: 'Edge',
    description: 'Edge groups, edge stacks and edge jobs.',
  },
  {
    value: 'ADMIN',
    label: 'Administration',
    description:
      'Users, teams, registries, environment groups, access control and tags.',
  },
  {
    value: 'ALL',
    label: 'Everything',
    description:
      'Every operation of the API that has a tool, including the ones in no other group.',
  },
] as const;

export function toFormValues(
  enabled: boolean | undefined,
  settings: McpSettings | undefined
): McpFormValues {
  const profiles = settings?.Profiles || [];

  return {
    enabled: !!enabled,
    allowWrites: !!settings?.AllowWrites,
    enableProxy: !!settings?.EnableProxy,
    exposeSecretValues: !!settings?.ExposeSecretValues,
    guidance: !settings?.DisableGuidance,
    profiles: profiles.length > 0 ? profiles : defaultProfiles,
  };
}

export function toSettingsPayload(values: McpFormValues) {
  return {
    EnableMCPServer: values.enabled,
    MCPSettings: {
      AllowWrites: values.allowWrites,
      EnableProxy: values.enableProxy,
      ExposeSecretValues: values.exposeSecretValues,
      DisableGuidance: !values.guidance,
      Profiles: values.profiles,
    },
  };
}

/**
 * The switches that are being turned on and that widen what a caller of the
 * endpoint can do: each is confirmed before it is saved.
 */
export function riskyChanges(before: McpFormValues, after: McpFormValues) {
  const changes: string[] = [];

  if (!before.allowWrites && after.allowWrites) {
    changes.push(
      'Writes: MCP clients will be able to create, change and delete what their user can, including deploying workloads.'
    );
  }

  if (!before.enableProxy && after.enableProxy) {
    changes.push(
      'Proxies: MCP clients will be able to send requests straight to the Docker and Kubernetes APIs of the environments their user can access.'
    );
  }

  if (!before.exposeSecretValues && after.exposeSecretValues) {
    changes.push(
      'Secret values: environment variable values, Kubernetes Secret data, edge keys and webhook tokens will be sent to MCP clients, and from there to the model provider.'
    );
  }

  return changes;
}
