/**
 * Where each web log that was chosen is (S68). A server with several sites has a log of each, one
 * in a container has it wherever its folder is shared, and Caddy and Traefik write none until they
 * are told. A log that is not where Fluent Bit looks for it is nowhere, and nobody says so.
 */
import {
  WEB_LOG_PATHS,
  WEB_LOG_SOURCES,
  type SourceType,
  type WebLogSource,
} from '@centinela/shared';
import { useId } from 'react';
import { useTranslation } from 'react-i18next';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { TextArea } from '../../components/ui/Fields';
import { WEB_LOG_CONFIG } from './web-logs';

/** What somebody wrote for each one; the ones that they did not touch are not there. */
export type Places = Partial<Record<WebLogSource, string>>;

const usual = (source: WebLogSource): string => WEB_LOG_PATHS[source].join('\n');

export function WebLogPlaces({
  sources,
  places,
  invalid,
  onChange,
}: {
  sources: readonly SourceType[];
  places: Places;
  /** The one whose paths are not paths. */
  invalid: WebLogSource | undefined;
  onChange: (places: Places) => void;
}) {
  const { t } = useTranslation();
  const hintId = useId();
  const chosen = WEB_LOG_SOURCES.filter((source) => sources.includes(source));
  if (chosen.length === 0) return null;
  return (
    <fieldset className="flex flex-col gap-3" aria-describedby={hintId}>
      <legend className="mb-1 font-semibold text-fg">{t('hosts.add.places.title')}</legend>
      <p id={hintId} className="max-w-prose text-small text-muted">
        {t('hosts.add.places.hint')}
      </p>
      {chosen.map((source) => {
        const config = WEB_LOG_CONFIG[source];
        return (
          <div key={source} className="flex flex-col gap-1.5">
            <TextArea
              mono
              rows={Math.min(6, Math.max(2, (places[source] ?? usual(source)).split('\n').length))}
              label={t(`sources.${source}`)}
              hint={source === 'nginx_access' ? t('hosts.add.places.proxyManager') : undefined}
              value={places[source] ?? usual(source)}
              onChange={(event) => onChange({ ...places, [source]: event.target.value })}
              maxLength={4096}
              spellCheck={false}
              autoCapitalize="none"
              autoComplete="off"
              aria-invalid={invalid === source || undefined}
            />
            {config === undefined ? null : (
              <>
                <p className="text-small text-muted">
                  {t(
                    source === 'caddy_access'
                      ? 'hosts.add.places.caddy'
                      : 'hosts.add.places.traefik',
                  )}
                </p>
                <CodeBlock text={config} className="bg-code! text-caption!" />
                <CopyTextButton size="sm" value={config} label={t('hosts.ready.copy')} />
              </>
            )}
          </div>
        );
      })}
    </fieldset>
  );
}
