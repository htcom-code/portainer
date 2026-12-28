import { Settings as SettingsIcon } from 'lucide-react';
import { Field, Form, Formik, useFormikContext } from 'formik';

import { EdgeCheckinIntervalField } from '@/react/edge/components/EdgeCheckInIntervalField';
import { useUpdateSettingsMutation } from '@/react/portainer/settings/queries';
import { notifySuccess } from '@/portainer/services/notifications';

import { Widget } from '@@/Widget';
import { LoadingButton } from '@@/buttons';
import { FormControl } from '@@/form-components/FormControl';
import { Input } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';

import { type Settings } from '../../types';

import { validation } from './validation';
import { Values } from './types';
import { LogoFieldset } from './LogoFieldset';
import { ScreenBannerFieldset } from './ScreenBannerFieldset';
import { TemplatesUrlSection } from './TemplatesUrlSection';

export function ApplicationSettingsPanel({
  onSuccess,
  settings,
}: {
  onSuccess(settings: Settings): void;
  settings: Settings;
}) {
  const mutation = useUpdateSettingsMutation();

  const initialValues: Values = {
    edgeAgentCheckinInterval: settings.EdgeAgentCheckinInterval,
    loginBannerEnabled: !!settings.CustomLoginBanner,
    loginBanner: settings.CustomLoginBanner,
    logoEnabled: !!settings.LogoURL,
    logo: settings.LogoURL,
    snapshotInterval: settings.SnapshotInterval,
    templatesUrl: settings.TemplatesURL,
    auditLogRetentionDays: settings.AuditLogRetentionDays || 90,
    recordActivityValues: !!settings.RecordActivityValues,
    webhooksFromPrivateNetworksOnly:
      !!settings.WebhooksFromPrivateNetworksOnly,
  };

  return (
    <Widget>
      <Widget.Title icon={SettingsIcon} title="Application settings" />
      <Widget.Body>
        <Formik
          initialValues={initialValues}
          onSubmit={handleSubmit}
          validationSchema={validation}
          validateOnMount
        >
          <InnerForm isLoading={mutation.isLoading} />
        </Formik>
      </Widget.Body>
    </Widget>
  );

  function handleSubmit(values: Values) {
    mutation.mutate(
      {
        SnapshotInterval: values.snapshotInterval,
        LogoURL: values.logo,
        CustomLoginBanner: values.loginBanner,
        TemplatesURL: values.templatesUrl,
        EdgeAgentCheckinInterval: values.edgeAgentCheckinInterval,
        AuditLogRetentionDays: values.auditLogRetentionDays,
        RecordActivityValues: values.recordActivityValues,
        WebhooksFromPrivateNetworksOnly: values.webhooksFromPrivateNetworksOnly,
      },
      {
        onSuccess(settings) {
          notifySuccess('Success', 'Application settings updated');
          onSuccess(settings);
        },
      }
    );
  }
}

function InnerForm({ isLoading }: { isLoading: boolean }) {
  const { values, setFieldValue, isValid, errors } = useFormikContext<Values>();

  return (
    <Form className="form-horizontal">
      <FormControl
        label="Snapshot interval"
        inputId="snapshot_interval"
        errors={errors.snapshotInterval}
        required
      >
        <Field
          as={Input}
          id="snapshot_interval"
          placeholder="e.g. 15m"
          name="snapshotInterval"
        />
      </FormControl>

      <EdgeCheckinIntervalField
        value={values.edgeAgentCheckinInterval}
        label="Edge agent default poll frequency"
        isDefaultHidden
        onChange={(value) => setFieldValue('edgeAgentCheckinInterval', value)}
      />

      <LogoFieldset />

      <ScreenBannerFieldset />

      <TemplatesUrlSection />

      <FormControl
        label="Keep logs for (days)"
        inputId="audit_log_retention"
        errors={errors.auditLogRetentionDays}
        tooltip="Authentication and activity logs that are older are removed for good."
        required
      >
        <Field
          as={Input}
          id="audit_log_retention"
          type="number"
          min="1"
          max="3650"
          name="auditLogRetentionDays"
          data-cy="settings-auditLogRetentionInput"
        />
      </FormControl>

      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            labelClass="col-sm-3 col-lg-2"
            data-cy="settings-recordActivityValuesSwitch"
            label="Record values in activity logs"
            checked={values.recordActivityValues}
            name="recordActivityValues"
            onChange={(checked) =>
              setFieldValue('recordActivityValues', checked)
            }
          />
        </div>

        <div className="col-sm-12 text-muted small mt-2">
          Shows what a request changed. Numbers, switches, names and images are
          recorded, all other text is masked.
        </div>
      </div>

      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            labelClass="col-sm-3 col-lg-2"
            data-cy="settings-webhooksPrivateOnlySwitch"
            label="Webhooks from private networks only"
            checked={values.webhooksFromPrivateNetworksOnly}
            name="webhooksFromPrivateNetworksOnly"
            onChange={(checked) =>
              setFieldValue('webhooksFromPrivateNetworksOnly', checked)
            }
          />
        </div>

        <div className="col-sm-12 text-muted small mt-2">
          Refuses calls to stack, service and container webhooks from public
          addresses. Behind a reverse proxy, declare it with the
          --trusted-proxies flag: otherwise all calls through it are refused.
        </div>
      </div>

      <div className="form-group">
        <div className="col-sm-12">
          <LoadingButton
            isLoading={isLoading}
            disabled={!isValid}
            data-cy="settings-saveSettingsButton"
            loadingText="Saving..."
          >
            Save application settings
          </LoadingButton>
        </div>
      </div>
    </Form>
  );
}
