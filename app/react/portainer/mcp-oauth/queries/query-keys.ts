export const queryKeys = {
  base: () => ['mcp-oauth'] as const,
  consent: (request: string) =>
    [...queryKeys.base(), 'consent', request] as const,
  applications: (all: boolean) =>
    [...queryKeys.base(), 'applications', { all }] as const,
};
