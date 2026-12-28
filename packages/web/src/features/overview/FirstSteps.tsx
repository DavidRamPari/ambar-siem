/**
 * What there is to do after installing Ámbar (S43). Until something arrives the Overview has
 * nothing to show, and zeros would look like a quiet day: these steps are in its place. After
 * that, an administrator sees in one line the ones that are left, until they are done or hidden.
 */
import type { Status } from '@centinela/shared';
import { Circle, CircleCheck, ListChecks, X } from 'lucide-react';
import { useState } from 'react';
import { useTranslation } from 'react-i18next';
import { Link } from 'react-router';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { IS_DEMO } from '../../demo/is-demo';
import { DEMO_URL, settingsGuide } from '../../lib/links';
import { readStorage, writeStorage } from '../../lib/storage';
import { useCan, useSession } from '../auth/hooks';

/** In the order in which they help: without the first one the others do nothing. */
const STEPS = ['host', 'notices', 'secondFactor', 'people', 'retention'] as const;
/** `noticesTest` takes the place of `notices` once there is where to be told, until a test works. */
type Step = (typeof STEPS)[number] | 'noticesTest';

/** Where each one is done. How long events are kept is written in the server: the guide says how. */
const WHERE: Readonly<Record<Exclude<Step, 'retention'>, string>> = {
  host: '/hosts?add',
  notices: '/notifications',
  noticesTest: '/notifications',
  secondFactor: '/account',
  people: '/accounts',
};

const HIDDEN = 'ambar.first-steps-hidden';
const LINK = 'text-link underline decoration-transparent underline-offset-3 hover:decoration-link';

function useSteps(status: Status): { step: Step; done: boolean }[] {
  const session = useSession();
  const { noticesAdded, ...steps } = status.steps;
  const done = { ...steps, secondFactor: session.data?.secondFactor === true };
  const nameOf = (step: (typeof STEPS)[number]): Step =>
    step === 'notices' && noticesAdded && !done.notices ? 'noticesTest' : step;
  return STEPS.map((step) => ({ step: nameOf(step), done: done[step] })).filter(
    // The installer writes it. It is only here for whoever installed it by hand.
    ({ step, done }) => step !== 'retention' || !done,
  );
}

/** In the place of everything else, while nothing has arrived. */
export function FirstSteps({ status }: { status: Status }) {
  const { t, i18n } = useTranslation();
  const steps = useSteps(status);
  const administrator = useCan('admin');
  const uploads = useCan('analyst');
  return (
    <section
      aria-labelledby="first-steps"
      className="answer-frame px-3.5 py-4 sm:px-[22px] sm:py-5"
    >
      <h2 id="first-steps" className="text-lead font-bold text-fg">
        {t(administrator ? 'overview.steps.title' : 'overview.steps.waiting')}
      </h2>
      <p className="mt-0.5 max-w-prose text-muted">
        {t(administrator ? 'overview.steps.hint' : 'overview.steps.waitingHint')}
      </p>
      {administrator ? (
        <ul className="mt-3">
          {steps.map(({ step, done }) => (
            <li key={step} data-done={done} className="flex gap-3 border-t border-line py-3.5">
              {done ? (
                <CircleCheck
                  role="img"
                  aria-label={t('overview.steps.done')}
                  strokeWidth={2}
                  className="mt-0.5 size-5 shrink-0 text-ok"
                />
              ) : (
                <Circle
                  role="img"
                  aria-label={t('overview.steps.toDo')}
                  strokeWidth={2}
                  className="mt-0.5 size-5 shrink-0 text-muted"
                />
              )}
              <div className="flex min-w-0 flex-1 flex-wrap items-start justify-between gap-x-6 gap-y-2">
                <div className="min-w-0 flex-1 basis-80">
                  <h3 className="font-bold text-fg">{t(`overview.steps.${step}.title`)}</h3>
                  <p className="mt-0.5 max-w-prose text-muted">
                    {t(`overview.steps.${step}.text`)}
                  </p>
                </div>
                {done ? null : step === 'retention' ? (
                  <span className="inline-flex min-h-7 items-center">
                    <ExternalLink href={settingsGuide(i18n.resolvedLanguage)}>
                      {t('overview.steps.retention.action')}
                    </ExternalLink>
                  </span>
                ) : (
                  <Link to={WHERE[step]} className={`inline-flex min-h-7 items-center ${LINK}`}>
                    {t(`overview.steps.${step}.action`)}
                  </Link>
                )}
              </div>
            </li>
          ))}
        </ul>
      ) : null}
      {IS_DEMO ? null : (
        <p className="mt-3 border-t border-line pt-3.5 text-muted">
          {t('overview.steps.demo')}{' '}
          <ExternalLink href={DEMO_URL}>{t('overview.steps.demoLink')}</ExternalLink>
          {uploads ? (
            <>
              {' '}
              {t('overview.steps.or')}{' '}
              <Link to="/ingest" className={LINK}>
                {t('overview.steps.upload')}
              </Link>
            </>
          ) : null}
        </p>
      )}
    </section>
  );
}

/** Once something arrives: what is left, in one line, for whoever can do it. */
export function StepsLeft({ status }: { status: Status }) {
  const { t, i18n } = useTranslation();
  const left = useSteps(status).filter(({ done }) => !done);
  const administrator = useCan('admin');
  const [hidden, setHidden] = useState(() => readStorage(HIDDEN) === 'yes');
  if (IS_DEMO || !administrator || hidden || left.length === 0) return null;
  return (
    <section
      aria-labelledby="steps-left"
      className="mb-4 flex flex-wrap items-center gap-x-5 gap-y-1.5 border-l-2 border-line-strong py-1 pl-3"
    >
      <h2 id="steps-left" className="flex items-center gap-2 font-bold text-fg">
        <ListChecks aria-hidden="true" strokeWidth={2} className="size-4 shrink-0 text-muted" />
        {t('overview.steps.left', { count: left.length })}
      </h2>
      <ul className="flex flex-wrap items-center gap-x-5 gap-y-1.5">
        {left.map(({ step }) => (
          <li key={step} className="inline-flex min-h-7 items-center">
            {step === 'retention' ? (
              <ExternalLink href={settingsGuide(i18n.resolvedLanguage)}>
                {t('overview.steps.retention.short')}
              </ExternalLink>
            ) : (
              <Link to={WHERE[step]} className={LINK}>
                {t(`overview.steps.${step}.short`)}
              </Link>
            )}
          </li>
        ))}
      </ul>
      <button
        type="button"
        onClick={() => {
          writeStorage(HIDDEN, 'yes');
          setHidden(true);
        }}
        className="inline-flex min-h-7 items-center gap-1 text-small text-muted hover:text-fg"
      >
        <X aria-hidden="true" strokeWidth={2} className="size-3.5" />
        {t('overview.steps.hide')}
      </button>
    </section>
  );
}
