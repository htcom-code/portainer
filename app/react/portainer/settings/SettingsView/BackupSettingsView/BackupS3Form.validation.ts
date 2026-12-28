import { SchemaOf, object, string, boolean, number } from 'yup';

import { BackupS3Settings } from './types';

const REQUIRED = 'This field is required.';

export function validationSchema({
  hasSecretAccessKey,
  hasPassword,
}: {
  hasSecretAccessKey: boolean;
  hasPassword: boolean;
}): SchemaOf<BackupS3Settings> {
  return object({
    scheduleAutomaticBackup: boolean().default(false),
    // The server checks the rule itself
    cronRule: string()
      .default('')
      .when('scheduleAutomaticBackup', {
        is: true,
        then: (schema) =>
          schema
            .required(REQUIRED)
            .matches(
              /^\s*(\S+\s+){4}\S+\s*$/,
              'Please enter a cron rule with five fields.'
            ),
      }),
    accessKeyID: string().default('').required(REQUIRED),
    secretAccessKey: hasSecretAccessKey
      ? string().default('')
      : string().default('').required(REQUIRED),
    region: string().default(''),
    bucketName: string().default('').required(REQUIRED),
    prefix: string().default(''),
    s3CompatibleHost: string()
      .default('')
      .matches(
        /^(https?:\/\/.+)?$/,
        'S3 host must begin with http:// or https://.'
      ),
    password: string()
      .default('')
      .test('required', REQUIRED, (value) => hasPassword || !!value)
      .test(
        'length',
        'The password must have at least 12 characters.',
        (value) => !value || value.length >= 12
      ),
    retention: number()
      .default(14)
      .typeError(REQUIRED)
      .required(REQUIRED)
      .integer('Please enter a whole number.')
      .min(1, 'At least one backup has to be kept.')
      .max(1000, 'At most 1000 backups can be kept.'),
  });
}
