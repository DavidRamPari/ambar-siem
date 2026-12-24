import { useMemo } from 'react';
import { useFormat } from '../../lib/format';

/** The name of a country in the language of the page. */
export function useCountryName(): (code: string) => string {
  const { locale } = useFormat();
  return useMemo(() => {
    const names = new Intl.DisplayNames([locale], { type: 'region', fallback: 'code' });
    return (code) => {
      try {
        return names.of(code) ?? code;
      } catch {
        return code;
      }
    };
  }, [locale]);
}
