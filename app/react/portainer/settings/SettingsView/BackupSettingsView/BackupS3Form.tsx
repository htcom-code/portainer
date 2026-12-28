import { Formik, Form, Field, useFormikContext } from 'formik';
import { Upload } from 'lucide-react';

import { success as notifySuccess } from '@/portainer/services/notifications';

import { FormControl } from '@@/form-components/FormControl';
import { FormSection } from '@@/form-components/FormSection';
import { LoadingButton } from '@@/buttons/LoadingButton';
import { Input } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';
import { TextTip } from '@@/Tip/TextTip';

import {
  useBackupS3Settings,
  useExportS3BackupMutation,
  useUpdateBackupS3SettingsMutation,
} from './queries';
import { BackupS3Model, BackupS3Response, BackupS3Settings } from './types';
import { validationSchema } from './BackupS3Form.validation';
import { BackupS3Status } from './BackupS3Status';

const DEFAULT_CRON_RULE = '0 2 * * *';
const SAVED = 'saved, enter a new one to replace it';

export function BackupS3Form() {
  const updateS3Mutate = useUpdateBackupS3SettingsMutation();
  const settingsQuery = useBackupS3Settings();

  if (!settingsQuery.data) {
    return null;
  }

  const settings = settingsQuery.data;

  return (
    <>
      <BackupS3Status />
      <Formik<BackupS3Settings>
        initialValues={toFormValues(settings)}
        validationSchema={() => validationSchema(settings)}
        onSubmit={(values, { resetForm }) =>
          updateS3Mutate.mutate(toPayload(values), {
            onSuccess() {
              // The secrets are saved now and do not have to stay in the page
              resetForm({
                values: { ...values, secretAccessKey: '', password: '' },
              });
              notifySuccess(
                'Success',
                'S3 backup settings saved successfully'
              );
            },
          })
        }
        validateOnMount
      >
        <InnerForm settings={settings} isSaving={updateS3Mutate.isLoading} />
      </Formik>
    </>
  );
}

function InnerForm({
  settings,
  isSaving,
}: {
  settings: BackupS3Response;
  isSaving: boolean;
}) {
  const { values, errors, setFieldValue, isValid } =
    useFormikContext<BackupS3Settings>();
  const exportS3Mutate = useExportS3BackupMutation();
  const isBusy = isSaving || exportS3Mutate.isLoading;

  return (
    <Form className="form-horizontal">
      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            name="schedule-automatic-backup"
            data-cy="settings-scheduleAutomaticBackupSwitch"
            labelClass="col-sm-3 col-lg-2"
            label="Schedule automatic backups"
            checked={values.scheduleAutomaticBackup}
            onChange={(checked) => {
              setFieldValue('scheduleAutomaticBackup', checked);
              if (checked && !values.cronRule) {
                setFieldValue('cronRule', DEFAULT_CRON_RULE);
              }
            }}
          />
        </div>
      </div>

      {values.scheduleAutomaticBackup && (
        <FormControl
          inputId="cron_rule"
          label="Cron rule"
          tooltip="Minute, hour, day of the month, month and day of the week, in the time zone of the Portainer server."
          errors={errors.cronRule}
          required
        >
          <Field
            id="cron_rule"
            name="cronRule"
            type="text"
            as={Input}
            placeholder={DEFAULT_CRON_RULE}
            data-cy="settings-backupCronRuleInput"
          />
        </FormControl>
      )}

      <FormControl
        label="S3 compatible host"
        inputId="s3_compatible_host"
        tooltip="Address of a compatible service such as SeaweedFS, with its port if it needs one."
        errors={errors.s3CompatibleHost}
      >
        <Field
          id="s3_compatible_host"
          name="s3CompatibleHost"
          type="text"
          as={Input}
          placeholder="leave empty for AWS S3"
          data-cy="settings-backupS3CompatibleHostInput"
        />
      </FormControl>

      <FormControl label="Region" inputId="region" errors={errors.region}>
        <Field
          id="region"
          name="region"
          type="text"
          as={Input}
          placeholder="default region is us-east-1 if left empty"
          data-cy="settings-backupRegionInput"
        />
      </FormControl>

      <FormControl
        label="Bucket name"
        inputId="bucket_name"
        errors={errors.bucketName}
        required
      >
        <Field
          id="bucket_name"
          name="bucketName"
          type="text"
          as={Input}
          data-cy="settings-backupBucketNameInput"
        />
      </FormControl>

      <FormControl
        label="Folder"
        inputId="prefix"
        tooltip="Folder in the bucket. Leave empty to store the backups at the top."
        errors={errors.prefix}
      >
        <Field
          id="prefix"
          name="prefix"
          type="text"
          as={Input}
          placeholder="portainer"
          data-cy="settings-backupPrefixInput"
        />
      </FormControl>

      <FormControl
        label="Access key ID"
        inputId="access_key_id"
        errors={errors.accessKeyID}
        required
      >
        <Field
          id="access_key_id"
          name="accessKeyID"
          type="text"
          as={Input}
          data-cy="settings-accessKeyIdInput"
        />
      </FormControl>

      <FormControl
        label="Secret access key"
        inputId="secret_access_key"
        errors={errors.secretAccessKey}
        required={!settings.hasSecretAccessKey}
      >
        <Field
          id="secret_access_key"
          name="secretAccessKey"
          type="password"
          as={Input}
          autoComplete="new-password"
          placeholder={settings.hasSecretAccessKey ? SAVED : ''}
          data-cy="settings-secretAccessKeyInput"
        />
      </FormControl>

      <FormControl
        label="Backups to keep"
        inputId="retention"
        tooltip="Older backups of this Portainer instance are removed from the bucket. Other files are never removed."
        errors={errors.retention}
        required
      >
        <Field
          id="retention"
          name="retention"
          type="number"
          min={1}
          max={1000}
          as={Input}
          data-cy="settings-backupRetentionInput"
        />
      </FormControl>

      <FormSection title="Security settings">
        <TextTip color="orange">
          The backup contains all credentials of this Portainer instance and is
          always encrypted. It cannot be restored without the password, so keep
          the password in another place too.
        </TextTip>
        <FormControl
          label="Password"
          inputId="password"
          errors={errors.password}
          required={!settings.hasPassword}
        >
          <Field
            id="password"
            name="password"
            type="password"
            as={Input}
            autoComplete="new-password"
            placeholder={settings.hasPassword ? SAVED : ''}
            data-cy="settings-backups3pw"
          />
        </FormControl>
      </FormSection>

      <div className="form-group">
        <div className="col-sm-12">
          <LoadingButton
            type="button"
            loadingText="Exporting..."
            isLoading={exportS3Mutate.isLoading}
            className="!ml-0"
            disabled={!isValid || isBusy}
            data-cy="settings-exportBackupS3Button"
            icon={Upload}
            onClick={() =>
              exportS3Mutate.mutate(toPayload(values), {
                onSuccess() {
                  notifySuccess(
                    'Success',
                    'Exported backup to S3 successfully'
                  );
                },
              })
            }
          >
            Export backup
          </LoadingButton>
        </div>
      </div>
      <div className="form-group">
        <div className="col-sm-12">
          <LoadingButton
            loadingText="Saving settings..."
            isLoading={isSaving}
            className="!ml-0"
            disabled={!isValid || isBusy}
            data-cy="settings-saveBackupSettingsButton"
          >
            Save backup settings
          </LoadingButton>
        </div>
      </div>
    </Form>
  );
}

function toFormValues(settings: BackupS3Response): BackupS3Settings {
  return {
    cronRule: settings.cronRule,
    accessKeyID: settings.accessKeyID,
    secretAccessKey: '',
    region: settings.region,
    bucketName: settings.bucketName,
    prefix: settings.prefix,
    password: '',
    s3CompatibleHost: settings.s3CompatibleHost,
    retention: settings.retention,
    scheduleAutomaticBackup: !!settings.cronRule,
  };
}

function toPayload({
  scheduleAutomaticBackup,
  ...values
}: BackupS3Settings): BackupS3Model {
  return {
    ...values,
    cronRule: scheduleAutomaticBackup ? values.cronRule : '',
  };
}
