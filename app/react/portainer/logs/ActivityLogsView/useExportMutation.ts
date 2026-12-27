import { useMutation } from '@tanstack/react-query';
import { saveAs } from 'file-saver';

import axios, { parseAxiosError } from '@/portainer/services/axios/axios';

export function useExportMutation(path: string) {
  return useMutation({
    mutationFn: (query: object) => exportLogs(path, query),
  });
}

async function exportLogs(path: string, query: object) {
  try {
    const { data, headers } = await axios.get<Blob>(path, {
      params: { ...query, limit: 0 },
      responseType: 'blob',
      headers: {
        'Content-type': 'text/csv',
      },
    });

    const contentDispositionHeader = headers['content-disposition'] || '';
    const filename =
      contentDispositionHeader.replace('attachment; filename=', '').trim() ||
      'logs.csv';
    saveAs(data, filename);
  } catch (err) {
    throw parseAxiosError(err, 'Failed exporting logs');
  }
}
