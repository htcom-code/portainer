import i18n from 'i18next';
import { initReactI18next } from 'react-i18next';
import LanguageDetector from 'i18next-browser-languagedetector';
import Backend from 'i18next-http-backend';

/**
 * Where the translations are, relative to the application and not to the host: behind a reverse proxy
 * Portainer may be served under a sub-path, and "/locales/..." would then leave it.
 * This module is evaluated before app/index.js gives the <base> element its href, so the path is computed
 * here, the same way, from the address of the page (the application always lives at its root, routes
 * are in the hash).
 */
export function localesPath(pathname: string = window.location.pathname) {
  const path = pathname.replace(/^\/+|\/+$/g, '');
  const basePath = path ? `/${path}/` : '/';

  return `${basePath}locales/{{lng}}/{{ns}}.json`;
}

i18n
  .use(Backend)
  .use(LanguageDetector)
  .use(initReactI18next)
  .init({
    debug: true,
    fallbackLng: 'en',
    backend: {
      loadPath: localesPath(),
    },
    interpolation: {
      escapeValue: false,
    },
  });

export default i18n;
