/**
 * The inventory as a file (S28): an organization already has the list of its machines and its
 * people in a spreadsheet. What it would change is said before it changes anything, and a row
 * that is wrong is named with its line.
 */
import {
  MAX_INVENTORY_LENGTH,
  type InventoryProblem,
  type InventoryResult,
} from '@centinela/shared';
import { Download } from 'lucide-react';
import { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { API_BASE } from '../../api/client';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useInventoryFile } from './hooks';

const EXAMPLE = {
  en: 'kind,name,importance,owner,note\nhost,dc-01,critical,Ana,Domain controller\nuser,maria.lopez,high,Ana,Finance',
  es: 'tipo;nombre;importancia;responsable;nota\nequipo;dc-01;crítica;Ana;Controlador de dominio\nusuario;maria.lopez;alta;Ana;Finanzas',
} as const;

export function InventoryDrawer({ onClose }: { onClose: () => void }) {
  const { t, i18n } = useTranslation();
  const toasts = useToasts();
  const format = useFormat();
  const file = useInventoryFile();
  const flight = useSingleFlight();
  const chooser = useRef<HTMLInputElement>(null);
  const hintId = useId();
  const [text, setText] = useState('');
  const [tooLong, setTooLong] = useState(false);
  /** What the file that is written now would change. */
  const [plan, setPlan] = useState<InventoryResult | null>(null);

  function write(next: string) {
    setText(next);
    setPlan(null);
    setTooLong(next.length > MAX_INVENTORY_LENGTH);
    file.reset();
  }

  async function choose(chosen: File | undefined) {
    if (chosen === undefined) return;
    // Four bytes for a character at most: a longer file is not read to know it.
    if (chosen.size > MAX_INVENTORY_LENGTH * 4) {
      setPlan(null);
      setTooLong(true);
      return;
    }
    write(readText(await chosen.arrayBuffer()));
  }

  const look = () =>
    flight.run(async () => {
      setPlan(await file.mutateAsync({ text, apply: false }));
    });
  const apply = () =>
    flight.run(async () => {
      const result = await file.mutateAsync({ text, apply: true });
      if (!result.applied) {
        setPlan(result);
        return;
      }
      const changed = result.added + result.changed;
      toasts.push({
        title: t('entities.inventory.done', { count: changed, value: format.number(changed) }),
      });
      onClose();
    });

  const ready = plan !== null && plan.wrong === 0 && plan.added + plan.changed > 0;
  const language = i18n.resolvedLanguage === 'es' ? 'es' : 'en';
  return (
    <Drawer eyebrow={t('pages.risk.title')} title={t('entities.inventory.title')} onClose={onClose}>
      <div className="flex flex-1 flex-col gap-5">
        <p className="max-w-prose text-muted">{t('entities.inventory.about')}</p>
        <section className="flex flex-col gap-2">
          <h3 className="font-bold text-fg">{t('entities.inventory.how')}</h3>
          <p className="max-w-prose text-muted">{t('entities.inventory.columns')}</p>
          <CodeBlock text={EXAMPLE[language]} />
        </section>
        <div className="flex flex-col gap-2">
          <TextArea
            mono
            label={t('entities.inventory.paste')}
            value={text}
            onChange={(event) => write(event.target.value)}
            rows={8}
            spellCheck={false}
            aria-describedby={hintId}
          />
          <p id={hintId} className="text-small text-muted">
            {t('entities.inventory.orFile')}
          </p>
          <input
            ref={chooser}
            type="file"
            accept=".csv,.txt,text/csv,text/plain"
            aria-label={t('entities.inventory.choose')}
            className="sr-only"
            tabIndex={-1}
            onChange={(event) => {
              void choose(event.target.files?.[0]);
              event.target.value = '';
            }}
          />
          <span className="flex flex-wrap gap-2">
            <Button size="sm" onClick={() => chooser.current?.click()}>
              {t('entities.inventory.choose')}
            </Button>
            <a
              href={`${API_BASE}/inventory`}
              download
              className="inline-flex h-8 items-center gap-1.5 rounded-control px-2 text-small font-semibold text-link hover:bg-hover active:bg-pressed"
            >
              <Download aria-hidden="true" strokeWidth={2} className="size-4" />
              {t('entities.inventory.download')}
            </a>
          </span>
        </div>
        {tooLong ? (
          <p role="alert" className="font-semibold text-danger">
            {t('entities.inventory.tooLong')}
          </p>
        ) : null}
        {file.isError ? <ErrorState error={file.error} /> : null}
        <div role="status">{plan ? <Plan plan={plan} /> : null}</div>
        <DrawerFooter>
          <div className="flex flex-wrap justify-between gap-2">
            <Button onClick={onClose}>{t('common.close')}</Button>
            {ready ? (
              <Button variant="primary" loading={flight.busy} onClick={apply}>
                {t('entities.inventory.apply')}
              </Button>
            ) : (
              <Button
                variant="primary"
                loading={flight.busy}
                disabled={text.trim() === '' || tooLong}
                onClick={look}
              >
                {t('entities.inventory.look')}
              </Button>
            )}
          </div>
        </DrawerFooter>
      </div>
    </Drawer>
  );
}

/** UTF-8, or what Excel writes in Spanish when it is not asked for it. */
function readText(bytes: ArrayBuffer): string {
  try {
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return new TextDecoder('windows-1252').decode(bytes);
  }
}

function Plan({ plan }: { plan: InventoryResult }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { added, changed, same, wrong, problems } = plan;
  if (wrong > 0) {
    return (
      <div className="flex flex-col gap-2">
        <p className="font-semibold text-danger">
          {t('entities.inventory.wrong', { count: wrong, value: format.number(wrong) })}
        </p>
        <ul className="flex flex-col gap-1.5">
          {problems.map((problem) => (
            <li key={`${problem.line} ${problem.code}`} className="border-t border-line pt-1.5">
              <ProblemText problem={problem} />
            </li>
          ))}
        </ul>
        {wrong > problems.length ? (
          <p className="text-muted">
            {t('common.more', { value: format.number(wrong - problems.length) })}
          </p>
        ) : null}
      </div>
    );
  }
  if (added + changed === 0) {
    return <p className="font-semibold text-fg">{t('entities.inventory.nothing')}</p>;
  }
  return (
    <p className="font-semibold text-fg">
      {t('entities.inventory.plan', {
        added: format.number(added),
        changed: format.number(changed),
        same: format.number(same),
      })}
    </p>
  );
}

function ProblemText({ problem: { line, code, value } }: { problem: InventoryProblem }) {
  const { t } = useTranslation();
  const format = useFormat();
  return (
    <>
      <strong className="font-bold">
        {t('entities.inventory.line', { value: format.number(line) })}
      </strong>{' '}
      {t(`entities.inventory.problems.${code}`)}
      {value === '' ? null : (
        <>
          {' '}
          <code className="font-mono text-small break-all">{value}</code>
        </>
      )}
    </>
  );
}
