import { array, string, boolean, object, SchemaOf } from 'yup';

import { AutoUpdateModel } from '../types';

import { isVariableName } from './WebhookVariablesField';

export function autoUpdateValidation(): SchemaOf<AutoUpdateModel> {
  return object({
    RepositoryAutomaticUpdates: boolean().default(false),
    RepositoryAutomaticUpdatesForce: boolean().default(false),
    RepositoryWebhookId: string().default(''),
    ForcePullImage: boolean().default(false),
    WebhookSignature: boolean(),
    WebhookVariables: webhookVariablesValidation(),
  });
}

export function webhookVariablesValidation() {
  return array(
    string()
      .default('')
      .required()
      .test('variable-name', 'Invalid variable name', isVariableName)
  );
}
