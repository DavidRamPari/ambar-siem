/**
 * Connectors (S17): sources Centinela reads by itself, starting with Microsoft 365's audit
 * log. Experimental: built against Microsoft's documented format, not yet a real tenant.
 * Without CONNECTOR_SECRET_KEY on the server the page says what to do and offers no form.
 * Direction D (S50): each connector is a panel, and "Add a connector" at the top right
 * opens the form in a side panel.
 */
import { Plus, PlugZap } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Badge } from '../../components/ui/Badges';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { PageHeader } from '../../components/ui/PageHeader';
import { Panel } from '../../components/ui/Panel';
import { EmptyState, ErrorState, LoadingState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { Can } from '../auth/access';
import { AddConnectorDrawer } from './AddConnector';
import { ConnectorList } from './ConnectorList';
import { useConnectors } from './hooks';

/** The command the notice shows: 32 random bytes in base64, the key's format. */
export const KEY_COMMAND = 'openssl rand -base64 32';

function KeyMissing() {
  const { t } = useTranslation();
  return (
    <Panel title={t('connectors.keyMissing.title')}>
      <div className="flex flex-col gap-3">
        <p className="max-w-prose text-muted">{t('connectors.keyMissing.description')}</p>
        <CodeBlock
          text={KEY_COMMAND}
          label={t('connectors.keyMissing.command')}
          className="max-w-xl bg-code!"
        />
        <p className="max-w-prose text-small text-muted">{t('connectors.keyMissing.restart')}</p>
      </div>
    </Panel>
  );
}

export default function ConnectorsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('connectors.title'));
  const connectors = useConnectors();
  const data = connectors.data;

  const [adding, setAdding] = useState(false);

  return (
    <section>
      <PageHeader
        title={t('connectors.title')}
        titleAside={<Badge className="font-bold">{t('connectors.experimental')}</Badge>}
        description={t('connectors.description')}
        actions={
          data?.available === true ? (
            <Can role="admin">
              <Button variant="primary" icon={Plus} onClick={() => setAdding(true)}>
                {t('connectors.addAction')}
              </Button>
            </Can>
          ) : null
        }
      />
      <div className="flex flex-col gap-4">
        {data?.available === false ? <KeyMissing /> : null}
        {data === undefined ? (
          connectors.isError ? (
            <ErrorState error={connectors.error} onRetry={() => connectors.refetch()} />
          ) : (
            <LoadingState label={t('connectors.loading')} />
          )
        ) : (
          <>
            {connectors.isRefetchError ? (
              <RefreshFailed error={connectors.error} onRetry={() => connectors.refetch()} />
            ) : null}
            {data.items.length === 0 && data.unreadable.length === 0 ? (
              // While connectors are off, the notice above already says what to do first.
              data.available ? (
                <div className="rounded-panel border border-line bg-raised px-4 py-4">
                  <EmptyState
                    compact
                    icon={PlugZap}
                    title={t('connectors.empty')}
                    description={t('connectors.emptyHint')}
                  />
                </div>
              ) : null
            ) : (
              <ConnectorList
                connectors={data.items}
                unreadable={data.unreadable}
                available={data.available}
              />
            )}
          </>
        )}
      </div>
      {adding && data?.available === true ? (
        <AddConnectorDrawer onClose={() => setAdding(false)} />
      ) : null}
    </section>
  );
}
