/**
 * Security: ingest tokens for agents, the keys of everybody's programs (S41) and the audit log
 * of analyst actions. Direction D (S50): "Create token" at the top right opens the form in a side panel.
 */
import { Plus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { PageHeader } from '../../components/ui/PageHeader';
import { AuditLogCard } from './AuditLogCard';
import { IngestTokensCard } from './IngestTokensCard';
import { EverybodysKeys } from './Keys';
import { useDocumentTitle } from '../../lib/document-title';

export default function SecurityPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('auth.security.title'));
  const [creating, setCreating] = useState(false);
  return (
    <section>
      <PageHeader
        title={t('auth.security.title')}
        description={t('auth.security.description')}
        actions={
          <Button variant="primary" icon={Plus} onClick={() => setCreating(true)}>
            {t('auth.tokens.create')}
          </Button>
        }
      />
      <div className="flex flex-col gap-4">
        <IngestTokensCard creating={creating} onCloseCreate={() => setCreating(false)} />
        <EverybodysKeys />
        <AuditLogCard />
      </div>
    </section>
  );
}
