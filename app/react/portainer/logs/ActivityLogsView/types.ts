export type ActivityChannel = 'ui' | 'api' | 'mcp' | 'webhook' | 'kubeconfig';

export interface ActivityLog {
  id: number;
  timestamp: number;
  username: string;
  /** Name of the environment */
  context: string;
  /** Method and path of the request */
  action: string;
  status: number;
  channel: ActivityChannel;
  apiKeyName?: string;
  origin: string;
}

export interface ActivityLogsResponse {
  logs: Array<ActivityLog>;
  totalCount: number;
}
