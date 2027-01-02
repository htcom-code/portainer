import { AxiosResponse } from 'axios';

import { notifyWarning } from '@/portainer/services/notifications';

/**
 * Shows the warning that the server adds to the response of a request that it
 * carried out, such as the start of an image that the image policy only warns about.
 */
export function notifyServerWarning({
  headers,
}: Pick<AxiosResponse, 'headers'>) {
  const warning = headers?.['x-portainer-warning'];
  if (typeof warning === 'string' && warning) {
    notifyWarning('Warning', decodeURIComponent(warning));
  }
}
