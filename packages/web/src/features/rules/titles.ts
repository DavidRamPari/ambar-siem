/**
 * The title of a rule in the language of the page (S54): the rules and the monitors of Ámbar have
 * one in Spanish too, and those of SigmaHQ have the one that their author gave them.
 */
import { titleIn, type Alert, type RuleMeta } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { isLanguage } from '../../i18n';

export interface Titles {
  ofAlert: (alert: Pick<Alert, 'ruleId' | 'ruleTitle'>) => string;
  ofRule: (rule: Pick<RuleMeta, 'id' | 'title'>) => string;
}

export function titlesIn(language: string | undefined): Titles {
  const lang = isLanguage(language) ? language : 'en';
  return {
    ofAlert: ({ ruleId, ruleTitle }) => titleIn(lang, { ruleId, title: ruleTitle }),
    ofRule: ({ id, title }) => titleIn(lang, { ruleId: id, title }),
  };
}

export function useTitles(): Titles {
  const { i18n } = useTranslation();
  return titlesIn(i18n.resolvedLanguage);
}
