export type ActivityChannel =
  'ui' | 'api' | 'mcp' | 'webhook' | 'kubeconfig' | 'gitops';

export interface ActivityLog {
  id: number;
  timestamp: number;
  username: string;
  /** Name of the environment */
  context: string;
  /** Method and path of the request, or a text for an automatic redeployment */
  action: string;
  /** What was sent, with its text masked, if the settings say that it is recorded */
  values?: string;
  status: number;
  channel: ActivityChannel;
  apiKeyName?: string;
  /** Name of the MCP tool */
  tool?: string;
  origin: string;
}

export interface ActivityLogsResponse {
  logs: Array<ActivityLog>;
  totalCount: number;
}
