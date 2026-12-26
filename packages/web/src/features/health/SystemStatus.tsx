import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { useHealth } from '../../api/hooks';
import { StatusLine, type StatusTone } from '../../components/ui/StatusLine';
import { useStatus } from './hooks';
import { inShort } from './says';

/**
 * Whether the server and its database answer and, when they do, the first thing that is wrong or
 * that everything works, with a link to the page that says more.
 */
export function SystemStatus() {
  const { t } = useTranslation();
  const health = useHealth();
  const status = useStatus();

  const line = (tone: StatusTone, label: string, linked: boolean) => (
    <span role="status">
      <StatusLine tone={tone}>
        {linked ? (
          <Link
            to="/health"
            className="underline decoration-transparent underline-offset-3 hover:decoration-current"
          >
            {label}
          </Link>
        ) : (
          label
        )}
      </StatusLine>
    </span>
  );

  if (health.isPending) return line('pending', t('health.server.checking'), false);
  if (health.isError) return line('warn', t('health.server.unreachable'), false);
  if (health.data.status !== 'ok') return line('warn', t('health.server.degraded'), false);
  if (status.isPending) return line('pending', t('health.server.checking'), false);
  if (status.data === undefined) return line('warn', t('health.server.unknown'), true);
  const { problems, ingest } = status.data;
  if (problems.length === 0 && ingest.lastAt === null)
    return line('warn', t('health.short.empty'), true);
  return line(problems.length === 0 ? 'ok' : 'warn', inShort(problems, t), true);
}
