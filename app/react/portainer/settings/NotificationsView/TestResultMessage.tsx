import { TextTip } from '@@/Tip/TextTip';
import { Alert } from '@@/Alert';

import { TestResult, TestStep } from './types';

const stepTitles: Record<TestStep, string> = {
  connect: 'No connection',
  tls: 'No secure connection',
  auth: 'Sign-in failed',
  sender: 'Sender not accepted',
  recipient: 'Recipient not accepted',
  send: 'Not accepted',
};

export function TestResultMessage({
  result,
  success,
}: {
  result?: TestResult;
  success: string;
}) {
  if (!result) {
    return null;
  }

  if (result.ok) {
    return (
      <TextTip color="green">
        {success} ({(result.milliseconds / 1000).toFixed(1)} s)
      </TextTip>
    );
  }

  return (
    <Alert color="error" title={stepTitles[result.step || 'send']}>
      <span className="break-words">{result.error}</span>
    </Alert>
  );
}
