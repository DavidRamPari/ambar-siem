/** What is said of a list of threat indicators (S27), when it is made and when it changes. */
import { MAX_LIST_DAYS, MAX_LIST_NAME_LENGTH, MAX_LIST_TEXT_LENGTH } from '@centinela/shared';
import { useTranslation } from 'react-i18next';
import { TextField } from '../../components/ui/Fields';
import type { ListDraft } from './drafts';

export function ListFields({
  draft,
  onChange,
}: {
  draft: ListDraft;
  onChange: (draft: ListDraft) => void;
}) {
  const { t } = useTranslation();
  const set = (field: keyof ListDraft) => (event: { target: { value: string } }) =>
    onChange({ ...draft, [field]: event.target.value });
  return (
    <>
      <TextField
        required
        label={t('threats.fields.name')}
        hint={t('threats.fields.nameHint')}
        value={draft.name}
        maxLength={MAX_LIST_NAME_LENGTH}
        autoComplete="off"
        onChange={set('name')}
      />
      <TextField
        label={t('threats.fields.origin')}
        hint={t('threats.fields.originHint')}
        value={draft.origin}
        maxLength={MAX_LIST_TEXT_LENGTH}
        autoComplete="off"
        onChange={set('origin')}
      />
      <TextField
        label={t('threats.fields.terms')}
        hint={t('threats.fields.termsHint')}
        value={draft.terms}
        maxLength={MAX_LIST_TEXT_LENGTH}
        autoComplete="off"
        onChange={set('terms')}
      />
      <TextField
        type="number"
        min={1}
        max={MAX_LIST_DAYS}
        step={1}
        label={t('threats.fields.days')}
        hint={t('threats.fields.daysHint')}
        value={draft.days}
        onChange={set('days')}
        className="w-40"
      />
    </>
  );
}
