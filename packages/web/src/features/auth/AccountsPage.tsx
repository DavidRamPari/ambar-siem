/** Accounts (S32): who can enter and what each person can do, for administrators. */
import type { Account } from '@centinela/shared';
import { clsx } from 'clsx';
import { UserPlus } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DataTable, TableSkeleton, type Column } from '../../components/ui/DataTable';
import { PageHeader } from '../../components/ui/PageHeader';
import { ErrorState, RefreshFailed } from '../../components/ui/States';
import { useDocumentTitle } from '../../lib/document-title';
import { useFormat } from '../../lib/format';
import { AccountDrawer } from './AccountDrawer';
import { useAccounts, useSession } from './hooks';
import { NewAccountDrawer } from './NewAccountDrawer';

export default function AccountsPage() {
  const { t } = useTranslation();
  useDocumentTitle(t('auth.accounts.title'));
  const format = useFormat();
  const accounts = useAccounts();
  const session = useSession();
  const [adding, setAdding] = useState(false);
  const [openId, setOpenId] = useState<string | null>(null);
  const items = accounts.data?.items ?? [];
  const open = items.find((account) => account.id === openId);

  const lastSignIn = (account: Account) =>
    account.lastSignInAt ? (
      <time dateTime={account.lastSignInAt} title={format.dateTime(account.lastSignInAt)}>
        {format.shortDateTime(account.lastSignInAt)}
      </time>
    ) : (
      <span className="text-muted">{t('auth.accounts.never')}</span>
    );

  const columns: Array<Column<Account>> = [
    {
      id: 'person',
      header: t('auth.accounts.person'),
      cell: (account) => <Person account={account} own={account.id === session.data?.id} />,
    },
    {
      id: 'role',
      header: t('auth.accounts.role'),
      cell: (account) => t(`auth.roles.${account.role}.name`),
      className: 'w-40',
    },
    {
      id: 'secondFactor',
      header: t('auth.accounts.secondFactor'),
      cell: (account) => <SecondFactor on={account.secondFactor} />,
      className: 'hidden @2xl:table-cell w-40',
    },
    {
      id: 'lastSignIn',
      header: t('auth.accounts.lastSignIn'),
      cell: lastSignIn,
      className: 'hidden @4xl:table-cell w-44 whitespace-nowrap',
    },
    {
      id: 'state',
      header: t('auth.accounts.state'),
      cell: (account) => <AccountState account={account} at={accounts.dataUpdatedAt} />,
      className: 'hidden @3xl:table-cell w-56',
    },
  ];

  return (
    <section>
      <PageHeader
        title={t('auth.accounts.title')}
        description={t('auth.accounts.description')}
        actions={
          <Button variant="primary" icon={UserPlus} onClick={() => setAdding(true)}>
            {t('auth.accounts.add')}
          </Button>
        }
      />
      {accounts.data === undefined ? (
        accounts.isError ? (
          <ErrorState error={accounts.error} onRetry={() => accounts.refetch()} />
        ) : (
          <TableSkeleton columns={columns} rows={4} label={t('auth.accounts.loading')} />
        )
      ) : (
        <>
          {accounts.isRefetchError ? (
            <RefreshFailed error={accounts.error} onRetry={() => accounts.refetch()} />
          ) : null}
          <DataTable
            caption={t('auth.accounts.title')}
            columns={columns}
            rows={items}
            getRowId={(account) => account.id}
            rowLabel={(account) => account.username}
            onOpen={(account) => setOpenId(account.id)}
            renderCard={(account) => (
              <span className="flex flex-col gap-1.5">
                <Person account={account} own={account.id === session.data?.id} />
                <span className="flex flex-wrap items-center gap-x-4 gap-y-1 text-small">
                  <span className="text-fg">{t(`auth.roles.${account.role}.name`)}</span>
                  <AccountState account={account} at={accounts.dataUpdatedAt} />
                </span>
              </span>
            )}
          />
        </>
      )}
      {adding ? <NewAccountDrawer onClose={() => setAdding(false)} /> : null}
      {open ? (
        <AccountDrawer
          account={open}
          own={open.id === session.data?.id}
          onClose={() => setOpenId(null)}
        />
      ) : null}
    </section>
  );
}

function Person({ account, own }: { account: Account; own: boolean }) {
  const { t } = useTranslation();
  return (
    <span className="flex min-w-0 flex-col">
      <span className="flex flex-wrap items-center gap-x-2">
        <span
          className={clsx(
            'font-bold break-words',
            account.disabledAt === null ? 'text-fg' : 'text-muted',
          )}
        >
          {account.name === '' ? account.username : account.name}
        </span>
        {own ? (
          <span className="rounded-badge border border-line-strong px-1.5 text-caption text-muted">
            {t('auth.accounts.you')}
          </span>
        ) : null}
      </span>
      {account.name === '' ? null : (
        <span className="font-mono text-small break-all text-muted">{account.username}</span>
      )}
    </span>
  );
}

/** A dot and the word, as in the rest of the dashboard: never the colour alone. */
function SecondFactor({ on }: { on: boolean }) {
  const { t } = useTranslation();
  return (
    <span className={clsx('inline-flex items-center gap-2', on ? 'text-fg' : 'text-muted')}>
      <span
        aria-hidden="true"
        className={clsx('size-[9px] shrink-0 rounded-full', on ? 'bg-ok' : 'bg-line-strong')}
      />
      {t(`auth.account.secondFactor.state.${on ? 'on' : 'off'}`)}
    </span>
  );
}

/** `at`: when the list was read, which says whether a temporary password still works. */
function AccountState({ account, at }: { account: Account; at: number }) {
  const { t } = useTranslation();
  const format = useFormat();
  if (account.disabledAt !== null) {
    return <span className="text-muted">{t('auth.accounts.disabled')}</span>;
  }
  const until = account.temporaryUntil;
  if (until === null) return <span className="text-fg">{t('auth.accounts.active')}</span>;
  return Date.parse(until) < at ? (
    <span className="text-warn">{t('auth.accounts.expired')}</span>
  ) : (
    <span
      className="text-fg"
      title={t('auth.accounts.temporaryUntil', { date: format.shortDateTime(until) })}
    >
      {t('auth.accounts.temporary')}
    </span>
  );
}
