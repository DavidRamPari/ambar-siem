/** The recovery codes, the only time that they are shown (S32): to copy, to download or on paper. */
import { Download } from 'lucide-react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { downloadText } from '../../lib/download';

export function RecoveryCodes({ codes, username }: { codes: string[]; username: string }) {
  const { t } = useTranslation();
  const text = `${t('auth.account.secondFactor.fileHead', { username })}\n\n${codes.join('\n')}\n`;
  return (
    <div className="flex flex-col gap-3">
      <p className="text-fg">{t('auth.account.secondFactor.keepHint')}</p>
      <ol
        aria-label={t('auth.account.secondFactor.keep')}
        className="grid grid-cols-1 gap-x-6 gap-y-1.5 rounded-control border border-line bg-code px-4 py-3 font-mono text-fg min-[420px]:grid-cols-2"
      >
        {codes.map((code) => (
          <li key={code}>{code}</li>
        ))}
      </ol>
      <div className="flex flex-wrap gap-2">
        <CopyTextButton value={text} label={t('auth.account.secondFactor.copyCodes')} />
        <Button icon={Download} onClick={() => downloadText('ambar-recovery-codes.txt', text)}>
          {t('auth.account.secondFactor.download')}
        </Button>
      </div>
    </div>
  );
}
