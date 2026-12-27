/**
 * Brings a file to a list of threat indicators (S27). It says first what the file has and which
 * lines cannot be used, because the lists that people publish have a bit of everything.
 */
import {
  INDICATOR_KINDS,
  MAX_LIST_FILE_BYTES,
  type IndicatorFileResult,
  type IndicatorList,
  type IndicatorProblem,
} from '@centinela/shared';
import { useId, useRef, useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { Segmented, TextArea } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { useListFile } from './hooks';
import { WhatItHas } from './parts';

type Mode = 'replace' | 'add';

export function BringFile({ list }: { list: IndicatorList }) {
  const { t } = useTranslation();
  const toasts = useToasts();
  const format = useFormat();
  const file = useListFile(list.id);
  const flight = useSingleFlight();
  const chooser = useRef<HTMLInputElement>(null);
  const hintId = useId();
  const [text, setText] = useState('');
  const [chosen, setChosen] = useState<File | null>(null);
  const [mode, setMode] = useState<Mode>('replace');
  const [plan, setPlan] = useState<IndicatorFileResult | null>(null);
  const has = list.counts.address + list.counts.domain + list.counts.file > 0;
  const tooLong = chosen !== null && chosen.size > MAX_LIST_FILE_BYTES;
  const body = chosen ?? text;
  const nothing = chosen === null && text.trim() === '';

  /** What was said of the file before is of another one. */
  function forget() {
    setPlan(null);
    file.reset();
  }
  const send = (apply: 'true' | 'false') => () =>
    flight.run(async () => {
      const result = await file.mutateAsync({ body, mode: has ? mode : 'replace', apply });
      if (!result.applied) {
        setPlan(result);
        return;
      }
      toasts.push({ title: t('threats.bring.done', { name: list.name }) });
      setText('');
      setChosen(null);
      forget();
    });

  const usable = plan !== null && INDICATOR_KINDS.some((kind) => plan.found[kind] > 0);
  const changes = plan !== null && plan.added + plan.removed > 0;
  return (
    <section className="flex flex-col gap-3">
      <h3 className="font-bold text-fg">
        {t(has ? 'threats.bring.again' : 'threats.bring.title')}
      </h3>
      <p id={hintId} className="max-w-prose text-muted">
        {t('threats.bring.how')}
      </p>
      <input
        ref={chooser}
        type="file"
        accept=".txt,.csv,.json,.jsonl,.list,.netset,.ipset,text/plain,text/csv"
        aria-label={t('threats.bring.choose')}
        className="sr-only"
        tabIndex={-1}
        onChange={(event) => {
          setChosen(event.target.files?.[0] ?? null);
          event.target.value = '';
          forget();
        }}
      />
      {chosen === null ? (
        <TextArea
          mono
          label={t('threats.bring.paste')}
          placeholder={'203.0.113.0/24\nmalware.example\n44d88612fea8a8f36de82e1278abb02f'}
          value={text}
          rows={6}
          spellCheck={false}
          aria-describedby={hintId}
          onChange={(event) => {
            setText(event.target.value);
            forget();
          }}
        />
      ) : (
        <p className="flex flex-wrap items-center gap-x-3 gap-y-1">
          <span className="font-mono [overflow-wrap:anywhere]">{chosen.name}</span>
          <span className="text-muted">{format.bytes(chosen.size)}</span>
          <Button
            size="sm"
            variant="quiet"
            onClick={() => {
              setChosen(null);
              forget();
            }}
          >
            {t('threats.bring.another')}
          </Button>
        </p>
      )}
      <span className="flex flex-wrap items-end gap-x-4 gap-y-3">
        {chosen === null ? (
          <Button size="sm" onClick={() => chooser.current?.click()}>
            {t('threats.bring.choose')}
          </Button>
        ) : null}
        {has ? (
          <Segmented<Mode>
            compact
            label={t('threats.bring.mode')}
            showLabel={false}
            options={[
              { value: 'replace', label: t('threats.bring.modes.replace') },
              { value: 'add', label: t('threats.bring.modes.add') },
            ]}
            value={mode}
            onChange={(next) => {
              setMode(next);
              forget();
            }}
          />
        ) : null}
      </span>
      {tooLong ? (
        <p role="alert" className="font-semibold text-danger">
          {t('threats.bring.tooLong', { size: format.bytes(MAX_LIST_FILE_BYTES) })}
        </p>
      ) : null}
      {file.isError ? <ErrorState error={file.error} /> : null}
      <div role="status">{plan ? <Plan plan={plan} /> : null}</div>
      <span className="flex flex-wrap gap-2">
        {usable && changes ? (
          <Button variant="primary" loading={flight.busy} onClick={send('true')}>
            {t('threats.bring.apply')}
          </Button>
        ) : (
          <Button
            variant={has ? 'secondary' : 'primary'}
            loading={flight.busy}
            disabled={nothing || tooLong || plan !== null}
            onClick={send('false')}
          >
            {t('threats.bring.look')}
          </Button>
        )}
      </span>
    </section>
  );
}

function Plan({ plan }: { plan: IndicatorFileResult }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { found, added, removed, problems } = plan;
  const total = found.address + found.domain + found.file;
  const out = problems.filter(({ code }) => code !== 'bad-date');
  const undated = problems.filter(({ code }) => code === 'bad-date');
  return (
    <div className="flex flex-col gap-2">
      {total === 0 ? (
        <p className="font-semibold text-danger">{t('threats.bring.nothing')}</p>
      ) : (
        <p className="font-semibold text-fg">
          <WhatItHas list={{ counts: { ...found, expired: 0 } }} />.{' '}
          {added + removed === 0
            ? t('threats.bring.same')
            : t('threats.bring.plan', {
                added: format.number(added),
                removed: format.number(removed),
              })}
        </p>
      )}
      <Problems intro={t('threats.bring.left')} problems={out} />
      <Problems intro={t('threats.bring.undated')} problems={undated} />
    </div>
  );
}

function Problems({ intro, problems }: { intro: string; problems: readonly IndicatorProblem[] }) {
  if (problems.length === 0) return null;
  return (
    <>
      <p className="text-muted">{intro}</p>
      <ul className="flex flex-col gap-1.5">
        {problems.map((problem) => (
          <li key={problem.code} className="border-t border-line pt-1.5">
            <ProblemText problem={problem} />
          </li>
        ))}
      </ul>
    </>
  );
}

function ProblemText({ problem: { code, lines, examples } }: { problem: IndicatorProblem }) {
  const { t } = useTranslation();
  const format = useFormat();
  const [first] = examples;
  return (
    <>
      <strong className="font-bold">
        {t('threats.bring.lines', { count: lines, value: format.number(lines) })}
      </strong>{' '}
      {t(`threats.problems.${code}`)}{' '}
      {first === undefined ? null : (
        <span className="text-small text-muted">
          {t('threats.bring.example', { line: format.number(first.line) })}{' '}
          <code className="font-mono [overflow-wrap:anywhere]">{first.value}</code>
        </span>
      )}
    </>
  );
}
