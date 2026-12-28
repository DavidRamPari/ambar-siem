/**
 * Links built from data (rule references, rule URLs, what a threat list gives): only http(s) URLs
 * become hrefs, and only when their site is where it seems. `https://ambar.example@evil.example/`
 * goes to the second name, and whoever reads it sees the first.
 */
export function safeHref(url: string | null | undefined): string | undefined {
  if (!url) return undefined;
  try {
    const parsed = new URL(url);
    if (parsed.username !== '' || parsed.password !== '') return undefined;
    return parsed.protocol === 'https:' || parsed.protocol === 'http:' ? parsed.href : undefined;
  } catch {
    return undefined;
  }
}

/** attack.mitre.org page of a technique id (`T1110.001` → `/techniques/T1110/001/`). */
export function techniqueUrl(id: string): string {
  return `https://attack.mitre.org/techniques/${id.toUpperCase().replace('.', '/')}/`;
}

export const DRL_URL = 'https://github.com/SigmaHQ/Detection-Rule-License';

/** Ámbar with made-up data, in the browser (S51). */
export const DEMO_URL = 'https://davidrampari.github.io/ambar-siem/';

/** The license of Ámbar's code (S49). */
export const AGPL_URL = 'https://www.gnu.org/licenses/agpl-3.0.html';

/** Where Ámbar's source code is published; AGPL-3.0 section 13 asks to offer it to users. */
export const SOURCE_URL = 'https://github.com/DavidRamPari/ambar-siem';
/** Where a fault that somebody could use is told, which only who makes Ámbar reads. */
export const PRIVATE_REPORT_URL = `${SOURCE_URL}/security/advisories/new`;

/** What the guide says of the copies of the database (S45), in the language of the page. */
export const copiesGuide = (language: string | undefined): string =>
  `${SOURCE_URL}/blob/main/docs/${language === 'es' ? 'INSTALL.es.md#copias' : 'INSTALL.md#copies'}`;

/** What the guide says of the certificate that an organization gave (S43, S58), as those above. */
export const certificateGuide = (language: string | undefined): string =>
  `${SOURCE_URL}/blob/main/docs/${language === 'es' ? 'INSTALL.es.md#su-certificado' : 'INSTALL.md#its-certificate'}`;

/** What the guide says of changing a setting (S43, S54), in the language of the page. */
export const settingsGuide = (language: string | undefined): string =>
  `${SOURCE_URL}/blob/main/docs/${language === 'es' ? 'INSTALL.es.md#cuidarlo' : 'INSTALL.md#look-after-it'}`;

/** How a secret of the configuration is changed (S41), which is only written in English. */
export const SECRETS_GUIDE = `${SOURCE_URL}/blob/main/docs/SECURITY.md#changing-a-secret`;
