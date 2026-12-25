import { SchemaOf, boolean, object, string } from 'yup';

import { ApiKeyFormValues, parseEndOfDay } from './types';

export function getAPITokenValidationSchema(
  requirePassword: boolean
): SchemaOf<ApiKeyFormValues> {
  return object({
    password: requirePassword
      ? string().required('Password is required.')
      : string().optional(),
    description: string()
      .max(128, 'Description must be at most 128 characters')
      .required('Description is required.'),
    expiry: string().required('Expiry is required.'),
    expiryDate: string()
      .optional()
      .test(
        'future-date',
        'Choose a date that has not passed.',
        function validateExpiryDate(value) {
          if (this.parent.expiry !== 'custom') {
            return true;
          }

          const endOfDay = parseEndOfDay(value);
          return !!endOfDay && endOfDay.getTime() > Date.now();
        }
      ),
    readOnly: boolean().required(),
  });
}
