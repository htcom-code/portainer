import { http, HttpResponse } from 'msw';

import { server } from '@/setup-tests/server';
import { Environment } from '@/react/portainer/environments/types';
import { ResourceControlOwnership } from '@/react/portainer/access-control/types';

import { ContainerListViewModel } from '../types';

import { createOrReplace } from './useCreateMutation';
import { CreateContainerRequest } from './types';

const docker = '/api/endpoints/:id/docker';

/** replaces a container that has a webhook, and returns the calls to the webhooks API */
async function replaceContainer(enableWebhook: boolean) {
  const calls: Array<unknown> = [];

  server.use(
    http.get('/api/webhooks', () => HttpResponse.json([{ Id: 7 }])),
    http.post('/api/webhooks', () => {
      calls.push('created');
      return HttpResponse.json({});
    }),
    http.put('/api/webhooks/:id', async ({ params, request }) => {
      calls.push([params.id, await request.json()]);
      return HttpResponse.json({});
    }),
    http.delete('/api/webhooks/:id', ({ params }) => {
      calls.push(['deleted', params.id]);
      return new HttpResponse(null, { status: 204 });
    }),
    http.post(`${docker}/containers/create`, () =>
      HttpResponse.json({
        Id: 'new',
        Portainer: { ResourceControl: { Id: 1 } },
      })
    ),
    http.post(`${docker}/containers/:containerId/:action`, () =>
      HttpResponse.json({})
    ),
    http.delete(`${docker}/containers/:containerId`, () =>
      HttpResponse.json({})
    ),
    http.put('/api/resource_controls/:id', () => HttpResponse.json({}))
  );

  await createOrReplace({
    config: {} as CreateContainerRequest,
    values: {
      name: 'web',
      imageName: 'nginx',
      accessControl: {
        ownership: ResourceControlOwnership.ADMINISTRATORS,
        authorizedTeams: [],
        authorizedUsers: [],
      },
      enableWebhook,
    },
    environment: { Id: 1, Type: 1 } as Environment,
    oldContainer: {
      Id: 'old',
      Names: ['web'],
      State: 'exited',
    } as unknown as ContainerListViewModel,
    extraNetworks: [],
  });

  return calls;
}

describe('replacing a container that has a webhook', () => {
  it('keeps the address of the webhook', async () => {
    expect(await replaceContainer(true)).toEqual([
      ['7', { registryId: 0, resourceId: 'new' }],
    ]);
  });

  it('removes the webhook when it is switched off', async () => {
    expect(await replaceContainer(false)).toEqual([['deleted', '7']]);
  });
});
