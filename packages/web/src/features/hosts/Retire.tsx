/**
 * A host that is not going to send any more (S67): to say so, and what is left to do in the
 * machine and in the device, which Ámbar never touches. Its keys are revoked by the server; what
 * else could send in its name is told, because it is of others too.
 */
import {
  WINDOWS_WRITES_NO_MORE,
  fluentBitRemoval,
  type HostSummary,
  type SourceType,
  type StillAllowed,
} from '@centinela/shared';
import { ListPlus, TriangleAlert } from 'lucide-react';
import { useEffect, useId, useRef, useState, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { ErrorState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { FORTIGATE_REMOVAL, MIKROTIK_REMOVAL, RSYSLOG_REMOVAL } from './device-commands';
import { useRetireHost } from './hooks';
import { Commands } from './InstallSteps';
import { placesOf, type Place } from './places';

/** The question, under what an administrator changes every day. */
export function RetireSection({
  host,
  onRetired,
}: {
  host: HostSummary;
  onRetired: (stillAllowed: readonly StillAllowed[]) => void;
}) {
  const { t } = useTranslation();
  const [asked, setAsked] = useState(false);
  const retire = useRetireHost();
  const flight = useSingleFlight();
  const titleId = useId();
  return (
    <section aria-labelledby={titleId} className="flex flex-col gap-3 border-t border-line pt-5">
      <div className="flex flex-col gap-0.5">
        <h3 id={titleId} className="font-bold text-fg">
          {t('hosts.retire.title')}
        </h3>
        <p className="text-small text-muted">{t('hosts.retire.text')}</p>
      </div>
      {asked ? (
        <>
          <p role="alert" className="text-fg">
            {t('hosts.retire.sure', { host: host.name })}
          </p>
          <div className="flex flex-wrap gap-2">
            <Button
              variant="danger"
              loading={flight.busy}
              onClick={() =>
                flight.run(async () =>
                  onRetired((await retire.mutateAsync(host.name)).stillAllowed),
                )
              }
            >
              {t('hosts.retire.yes')}
            </Button>
            {/* The button that asked is gone, and the focus with it. */}
            <Button autoFocus onClick={() => setAsked(false)}>
              {t('hosts.device.stopNo')}
            </Button>
          </div>
        </>
      ) : (
        <Button
          variant="danger"
          className="w-fit"
          aria-label={t('hosts.retire.askOf', { host: host.name })}
          onClick={() => setAsked(true)}
        >
          {t('hosts.retire.ask')}
        </Button>
      )}
      {retire.isError ? <ErrorState error={retire.error} /> : null}
    </section>
  );
}

/** What nobody but a person can do: in the machine, and with the keys that are of others too. */
export function LeftToDo({
  host,
  sources,
  stillAllowed = [],
  justNow = false,
  onAgain,
}: {
  host: string;
  sources: readonly SourceType[];
  stillAllowed?: readonly StillAllowed[];
  /** It took the place of what somebody pressed, so the focus comes here. */
  justNow?: boolean;
  /** To add it again. */
  onAgain?: (() => void) | undefined;
}) {
  const { t } = useTranslation();
  const titleId = useId();
  const made = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (justNow) made.current?.focus();
  }, [justNow]);
  const places = placesOf(sources);
  return (
    <div className="flex flex-col gap-5">
      {justNow ? (
        <div
          ref={made}
          tabIndex={-1}
          role="status"
          className="flex flex-col gap-0.5 rounded-control border border-line bg-hover px-3 py-2.5 text-small"
        >
          <p className="font-bold text-fg">{t('hosts.retire.done', { host })}</p>
          <p className="text-muted">{t('hosts.retire.stays')}</p>
        </div>
      ) : null}
      {stillAllowed.length === 0 ? null : (
        <ul className="flex flex-col gap-2 text-small text-warn">
          {stillAllowed.map(({ by, label }) => (
            <li key={`${by} ${label ?? ''}`} className="flex items-start gap-1.5">
              <TriangleAlert
                aria-hidden="true"
                strokeWidth={2}
                className="mt-0.5 size-3.5 shrink-0"
              />
              <span className="min-w-0 [overflow-wrap:anywhere]">
                {t(`hosts.retire.still.${by}`, { label })}
              </span>
            </li>
          ))}
        </ul>
      )}
      {places.length === 0 ? null : (
        <section aria-labelledby={titleId} className="flex flex-col gap-3">
          <div className="flex flex-col gap-0.5">
            <h3 id={titleId} className="font-bold text-fg">
              {t('hosts.retire.left', { host })}
            </h3>
            <p className="text-small text-muted">{t('hosts.retire.gone')}</p>
          </div>
          {places.map((place) => (
            <PlaceSteps key={place} place={place} />
          ))}
        </section>
      )}
      {onAgain ? (
        <Button icon={ListPlus} className="w-fit" onClick={onAgain}>
          {t('hosts.retire.again')}
        </Button>
      ) : null}
    </div>
  );
}

const COMMANDS: Record<Place, string> = {
  linux: fluentBitRemoval('linux'),
  windows: fluentBitRemoval('windows'),
  fortigate: FORTIGATE_REMOVAL,
  mikrotik: MIKROTIK_REMOVAL,
  syslog: RSYSLOG_REMOVAL,
};

function PlaceSteps({ place }: { place: Place }) {
  const { t } = useTranslation();
  const small = (text: string): ReactNode => <p className="text-small text-muted">{text}</p>;
  return (
    <div className="flex flex-col gap-1.5">
      {small(t(`hosts.retire.places.${place}.before`))}
      <Commands text={COMMANDS[place]} />
      {place === 'mikrotik' || place === 'syslog'
        ? null
        : small(t(`hosts.retire.places.${place}.after`))}
      {place === 'windows' ? <Commands text={WINDOWS_WRITES_NO_MORE} /> : null}
    </div>
  );
}
