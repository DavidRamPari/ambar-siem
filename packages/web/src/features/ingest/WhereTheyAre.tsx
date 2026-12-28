/** Which files to upload, for whoever has never looked for a log (S72). */
import { useTranslation } from 'react-i18next';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { Panel } from '../../components/ui/Panel';

/** With what was rotated: `*` is also for those that end in `.1` or in `.2.gz`. */
const PLACES = [
  ['linux_auth', ['/var/log/auth.log*', '/var/log/secure*']],
  ['nginx_access', ['/var/log/nginx/access.log*']],
  ['apache_access', ['/var/log/apache2/access.log*', '/var/log/httpd/access_log*']],
] as const;

/** Facilities 4 and 10 are what the other systems write in `auth.log`. */
const JOURNAL =
  'sudo journalctl -o json --since "30 days ago" SYSLOG_FACILITY=4 SYSLOG_FACILITY=10 > journal.json';

export function WhereTheyAre() {
  const { t } = useTranslation();
  return (
    <Panel title={t('ingest.where.title')}>
      <div className="-mt-1 flex flex-col gap-3">
        <p className="text-small text-muted">{t('ingest.where.linux')}</p>
        <dl className="grid grid-cols-1 gap-x-6 gap-y-1.5 sm:grid-cols-[auto_minmax(0,1fr)]">
          {PLACES.map(([source, paths]) => (
            <div key={source} className="contents">
              <dt className="text-small text-fg">{t(`sources.${source}`)}</dt>
              <dd className="mb-1 flex flex-col font-mono text-small text-muted sm:mb-0">
                {paths.map((path) => (
                  <span key={path} className="[overflow-wrap:anywhere]">
                    {path}
                  </span>
                ))}
              </dd>
            </div>
          ))}
        </dl>
        <Command program="journalctl" says={t('ingest.where.journal')} text={JOURNAL} />
        <Command program="scp" says={t('ingest.where.copy')} text={t('ingest.where.copyCommand')} />
      </div>
    </Panel>
  );
}

function Command({ program, says, text }: { program: string; says: string; text: string }) {
  const { t } = useTranslation();
  return (
    <div className="flex flex-col gap-1.5">
      <div className="flex items-end justify-between gap-3">
        <p className="text-small text-muted">{says}</p>
        <CopyTextButton size="sm" value={text} label={t('ingest.curl.copy')} what={program} />
      </div>
      <CodeBlock text={text} label={says} className="bg-code! text-caption!" />
    </div>
  );
}
