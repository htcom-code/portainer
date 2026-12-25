import { get, keyBuilder, set } from '@/react/hooks/useLocalStorage';

export const LoginMethod = {
  Password: 'password',
  OAuth: 'oauth',
} as const;

export type LoginMethod = (typeof LoginMethod)[keyof typeof LoginMethod];

const LOGIN_METHOD_KEY = 'LOGIN_METHOD';

export function setLoginMethod(method: LoginMethod) {
  set(LOGIN_METHOD_KEY, method);
}

export function getLoginMethod(): LoginMethod | undefined {
  const method = get<unknown>(LOGIN_METHOD_KEY, undefined);
  return isLoginMethod(method) ? method : undefined;
}

export function clearLoginMethod() {
  localStorage.removeItem(keyBuilder(LOGIN_METHOD_KEY));
}

function isLoginMethod(value: unknown): value is LoginMethod {
  return value === LoginMethod.Password || value === LoginMethod.OAuth;
}

const OAUTH_PROVIDER_KEY = 'LOGIN_OAUTH_PROVIDER';

/**
 * Remembers which provider the user chose on the login screen, only to know where to send the
 * browser at logout. It has no part in the security of the login: the server keeps the state.
 */
export function setLoginOAuthProvider(providerId: string) {
  set(OAUTH_PROVIDER_KEY, providerId);
}

export function getLoginOAuthProvider(): string | undefined {
  const providerId = get<unknown>(OAUTH_PROVIDER_KEY, undefined);
  return typeof providerId === 'string' ? providerId : undefined;
}

export function clearLoginOAuthProvider() {
  localStorage.removeItem(keyBuilder(OAUTH_PROVIDER_KEY));
}
