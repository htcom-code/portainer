import { McpSettings } from '../types';

export interface McpFormValues {
  enabled: boolean;
  allowWrites: boolean;
  enableProxy: boolean;
  extraProtection: boolean;
  exposeSecretValues: boolean;
  guidance: boolean;
  profiles: string[];
  /** Comma-separated API tags */
  extraTags: string;
  limits: McpLimits;
}

/** 0 stands for the default of the server */
export interface McpLimits {
  TimeoutSeconds: number;
  MaxResponseCharacters: number;
  GuidanceTTLSeconds: number;
  MaxCallsPerUser: number;
  MaxCalls: number;
}

export const limitOptions: Array<{
  name: keyof McpLimits;
  label: string;
  description: string;
  defaultValue: number;
  min: number;
  max: number;
}> = [
  {
    name: 'TimeoutSeconds',
    label: 'Time limit (seconds)',
    description:
      'How long one tool call may take. Raise it for image builds and slow deployments; the client has a time limit of its own.',
    defaultValue: 120,
    min: 1,
    max: 3600,
  },
  {
    name: 'MaxResponseCharacters',
    label: 'Response length (characters)',
    description:
      'Longer responses are cut. Claude Code takes about 62,000 characters.',
    defaultValue: 50000,
    min: 1000,
    max: 1000000,
  },
  {
    name: 'GuidanceTTLSeconds',
    label: 'Repeat the guide after (seconds)',
    description:
      'After this time without a call, a client gets the operating guide again.',
    defaultValue: 1800,
    min: 1,
    max: 604800,
  },
  {
    name: 'MaxCallsPerUser',
    label: 'Simultaneous calls per user',
    description: 'All sessions of a user count together.',
    defaultValue: 16,
    min: 1,
    max: 1000,
  },
  {
    name: 'MaxCalls',
    label: 'Simultaneous calls in all',
    description: 'Bounds the memory that the endpoint can take.',
    defaultValue: 32,
    min: 1,
    max: 1000,
  },
];

export function invalidLimit(limits: McpLimits) {
  return limitOptions.find(({ name, min, max }) => {
    const value = limits[name];

    return (
      value !== 0 && (!Number.isInteger(value) || value < min || value > max)
    );
  });
}

export const defaultProfiles = ['BASE', 'DOCKER', 'KUBERNETES', 'GITOPS'];

export const profileOptions = [
  {
    value: 'BASE',
    label: 'Base',
    description: 'Sign-in, system status, settings and the message of the day.',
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
      'Users, teams, registries, environment groups, access control, tags and backup.',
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
    extraProtection: !!settings?.ExtraProtection,
    exposeSecretValues: !!settings?.ExposeSecretValues,
    guidance: !settings?.DisableGuidance,
    profiles: profiles.length > 0 ? profiles : defaultProfiles,
    extraTags: (settings?.ExtraTags || []).join(', '),
    limits: {
      TimeoutSeconds: settings?.TimeoutSeconds || 0,
      MaxResponseCharacters: settings?.MaxResponseCharacters || 0,
      GuidanceTTLSeconds: settings?.GuidanceTTLSeconds || 0,
      MaxCallsPerUser: settings?.MaxCallsPerUser || 0,
      MaxCalls: settings?.MaxCalls || 0,
    },
  };
}

export function toSettingsPayload(values: McpFormValues) {
  return {
    EnableMCPServer: values.enabled,
    MCPSettings: {
      AllowWrites: values.allowWrites,
      EnableProxy: values.enableProxy,
      ExtraProtection: values.extraProtection,
      ExposeSecretValues: values.exposeSecretValues,
      DisableGuidance: !values.guidance,
      Profiles: values.profiles,
      ExtraTags: values.extraTags
        .split(',')
        .map((tag) => tag.trim())
        .filter((tag) => tag !== ''),
      ...values.limits,
    },
  };
}

/**
 * What widens the access of a caller of the endpoint, because a switch changes
 * or because the endpoint is enabled with it: each is confirmed before it is
 * saved.
 */
export function riskyChanges(before: McpFormValues, after: McpFormValues) {
  const changes: string[] = [];
  const enabling = !before.enabled && after.enabled;

  if ((enabling || !before.allowWrites) && after.allowWrites) {
    changes.push(
      'Writes: MCP clients will be able to create, change and delete what their user can, including deploying workloads.'
    );
  }

  if ((enabling || !before.enableProxy) && after.enableProxy) {
    changes.push(
      'Proxies: MCP clients will be able to send requests straight to the Docker and Kubernetes APIs of the environments their user can access.'
    );
  }

  if (before.extraProtection && !after.extraProtection) {
    changes.push(
      'No additional protection: MCP clients will be able to use the tools for sign-in, API keys, passwords, backups and the audit log, change the authentication settings, and read container files and Kubernetes Secrets, as far as their user can.'
    );
  }

  if ((enabling || !before.exposeSecretValues) && after.exposeSecretValues) {
    changes.push(
      'Secret values: the values of environment variables, and every other secret in a response, will be sent to MCP clients, and from there to the model provider.'
    );
  }

  return changes;
}
