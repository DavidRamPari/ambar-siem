import { useCallback } from 'react';
import { useTranslation } from 'react-i18next';
import { browserName } from '../../lib/browser-name';

/** "Chrome on Windows", from what a browser says that it is (S40). */
export function useBrowserName(): (userAgent: string | null) => string {
  const { t } = useTranslation();
  return useCallback(
    (userAgent) => {
      const { browser, system } = browserName(userAgent);
      if (browser !== null && system !== null) return t('auth.sessions.name', { browser, system });
      return browser ?? system ?? t('auth.sessions.unknown');
    },
    [t],
  );
}
