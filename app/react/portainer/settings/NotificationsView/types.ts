export const eventOptions = [
  { value: 'backup.failed', label: 'Backup to S3 failed' },
  { value: 'redeploy.failed', label: 'Automatic redeployment failed' },
  { value: 'redeploy.succeeded', label: 'Automatic redeployment succeeded' },
  { value: 'environment.down', label: 'Environment is down' },
  { value: 'environment.up', label: 'Environment is up again' },
  { value: 'signin.failures', label: 'Many failed sign-ins' },
  { value: 'user.pending', label: 'User is waiting for approval' },
] as const;

export type EventType = (typeof eventOptions)[number]['value'];

export type EmailSecurity = 'starttls' | 'ssl' | 'auto';

export interface EmailSettings {
  enabled: boolean;
  host: string;
  port: number;
  security: EmailSecurity;
  username: string;
  /** Empty to keep the saved one */
  password?: string;
  fromName: string;
  fromAddress: string;
  recipients: string[];
  events: EventType[];
}

export type WebhookFormat = 'reference' | 'full' | 'slack' | 'teams';

export interface WebhookSettings {
  /** Empty for a new webhook */
  id: string;
  name: string;
  enabled: boolean;
  url: string;
  format: WebhookFormat;
  events: EventType[];
}

export interface NotificationSettings {
  email: EmailSettings;
  webhooks: WebhookSettings[];
  failedSignIns: { count: number; minutes: number };
}

export interface NotificationSettingsResponse extends NotificationSettings {
  hasEmailPassword: boolean;
}

export type TestStep =
  | 'connect'
  | 'tls'
  | 'auth'
  | 'sender'
  | 'recipient'
  | 'send';

export interface TestResult {
  ok: boolean;
  step?: TestStep;
  error?: string;
  milliseconds: number;
}

export interface Delivery {
  id: number;
  eventId: number;
  eventType: EventType;
  target: string;
  targetName: string;
  state: 'pending' | 'sent' | 'failed' | 'skipped';
  timestamp: number;
  attempts: number;
  nextAttemptAt?: number;
  lastAttemptAt?: number;
  error?: string;
}
