export interface ApiKeyFormValues {
  password?: string;
  description: string;
  /** One of the expiry presets: 'never', a number of days, or 'custom' */
  expiry: string;
  /** The date of a custom expiry, as yyyy-mm-dd */
  expiryDate?: string;
  readOnly: boolean;
}

export const expiryOptions = [
  { value: 'never', label: 'Never' },
  { value: '7', label: '7 days' },
  { value: '30', label: '30 days' },
  { value: '90', label: '90 days' },
  { value: '365', label: '1 year' },
  { value: 'custom', label: 'On a date…' },
] as const;

export interface ApiKeyPayload {
  password?: string;
  description: string;
  /** Unix timestamp (UTC); 0 for a key that does not expire */
  expiresAt: number;
  readOnly: boolean;
}

const secondsPerDay = 24 * 60 * 60;

/**
 * The request that creates the key. A preset counts from now; a date means
 * the end of that day in the browser's time zone.
 */
export function toApiKeyPayload(
  values: ApiKeyFormValues,
  now: Date = new Date()
): ApiKeyPayload {
  return {
    password: values.password,
    description: values.description,
    expiresAt: expiryTimestamp(values, now),
    readOnly: values.readOnly,
  };
}

function expiryTimestamp(values: ApiKeyFormValues, now: Date) {
  if (values.expiry === 'never') {
    return 0;
  }

  if (values.expiry === 'custom') {
    const endOfDay = parseEndOfDay(values.expiryDate);
    return endOfDay ? Math.floor(endOfDay.getTime() / 1000) : 0;
  }

  const days = Number(values.expiry);
  if (!Number.isFinite(days) || days <= 0) {
    return 0;
  }

  return Math.floor(now.getTime() / 1000) + days * secondsPerDay;
}

/** The last second of a yyyy-mm-dd date, local time; undefined when it is not a date. */
export function parseEndOfDay(date?: string) {
  if (!date || !/^\d{4}-\d{2}-\d{2}$/.test(date)) {
    return undefined;
  }

  const [year, month, day] = date.split('-').map(Number);
  const parsed = new Date(year, month - 1, day, 23, 59, 59);

  return Number.isNaN(parsed.getTime()) ? undefined : parsed;
}
