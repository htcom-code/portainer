import { Field, Form, useFormikContext } from 'formik';

import { FormControl } from '@@/form-components/FormControl';
import { Input, Select } from '@@/form-components/Input';
import { SwitchField } from '@@/form-components/SwitchField';
import { LoadingButton } from '@@/buttons';

import { ApiKeyFormValues, expiryOptions } from './types';

interface Props {
  showAuthentication: boolean;
}

export function CreateUserAccessTokenInnerForm({ showAuthentication }: Props) {
  const { errors, values, handleSubmit, isValid, dirty, setFieldValue } =
    useFormikContext<ApiKeyFormValues>();

  return (
    <Form
      className="form-horizontal"
      onSubmit={handleSubmit}
      autoComplete="off"
    >
      {showAuthentication && (
        <FormControl
          inputId="password"
          label="Current password"
          required
          errors={errors.password}
        >
          <Field
            as={Input}
            type="password"
            id="password"
            name="password"
            value={values.password}
            autoComplete="new-password"
          />
        </FormControl>
      )}
      <FormControl
        inputId="description"
        label="Description"
        required
        errors={errors.description}
      >
        <Field
          as={Input}
          id="description"
          name="description"
          value={values.description}
        />
      </FormControl>
      <FormControl
        inputId="expiry"
        label="Expires"
        tooltip="After this time the token is refused everywhere. The expiry of a token cannot be changed later: create a new token instead."
        errors={errors.expiry}
      >
        <Select
          id="expiry"
          name="expiry"
          data-cy="create-access-token-expiry"
          options={expiryOptions}
          value={values.expiry}
          onChange={(e) => setFieldValue('expiry', e.target.value)}
        />
      </FormControl>
      {values.expiry === 'custom' && (
        <FormControl
          inputId="expiryDate"
          label="Expiry date"
          required
          errors={errors.expiryDate}
        >
          <Field
            as={Input}
            type="date"
            id="expiryDate"
            name="expiryDate"
            value={values.expiryDate}
            data-cy="create-access-token-expiry-date"
          />
        </FormControl>
      )}
      <div className="form-group">
        <div className="col-sm-12">
          <SwitchField
            label="Read-only"
            labelClass="col-sm-3 col-lg-2"
            name="readOnly"
            data-cy="create-access-token-read-only"
            checked={values.readOnly}
            onChange={(checked) => setFieldValue('readOnly', checked)}
            tooltip="A read-only token can view but not change anything, and cannot open a console, download a kubeconfig or start any other session. This cannot be lifted later: create a new token instead."
          />
        </div>
      </div>
      <LoadingButton
        disabled={!isValid || !dirty}
        data-cy="create-access-token-button"
        isLoading={false}
        loadingText="Adding access token..."
      >
        Add access token
      </LoadingButton>
    </Form>
  );
}
