/**
 * How a device that sends syslog does it (S65), in the panel of its host: what it is and from
 * which address, for everybody; and for an administrator, the steps again, a change, and to take
 * no more from it, which retires a host that sends in no other way (S67).
 */
import type { Device, HostSummary, StillAllowed } from '@centinela/shared';
import { ListChecks, Pencil } from 'lucide-react';
import { useId, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useSingleFlight } from '../../lib/single-flight';
import { Unheard } from './AddDevice';
import { DeviceFields } from './DeviceFields';
import { draftOfDevice, isAddress, refusalOfDevice } from './device-draft';
import { useDevices, useRemoveDevice, useRetireHost, useUpdateDevice } from './hooks';
import { isDevice } from './places';

export function DeviceSection({
  device,
  host,
  admin,
  onSteps,
  onRemoved,
  onRetired,
}: {
  device: Device;
  host: HostSummary;
  admin: boolean;
  onSteps: () => void;
  onRemoved: () => void;
  onRetired: (stillAllowed: readonly StillAllowed[]) => void;
}) {
  const { t } = useTranslation();
  const [doing, setDoing] = useState<'change' | 'stop' | null>(null);
  const unheard = useDevices().data?.collector.unheard.includes(device.name) === true;
  const titleId = useId();
  return (
    <section
      aria-labelledby={titleId}
      className="mb-5 flex flex-col gap-3 border-b border-line pb-5"
    >
      <div className="flex flex-col gap-0.5">
        <h3 id={titleId} className="font-bold text-fg">
          {t('hosts.device.how')}
        </h3>
        <p className="text-muted [overflow-wrap:anywhere]">
          {t('hosts.device.bySyslog', {
            kind: t(`hosts.device.kinds.${device.kind}`),
            address: device.address,
          })}
        </p>
      </div>
      {unheard ? (
        <Unheard device={device} />
      ) : host.status === 'waiting' ? (
        <p className="text-fg">{t('hosts.device.notYet')}</p>
      ) : null}
      {!admin ? null : doing === 'change' ? (
        <ChangeDevice device={device} onDone={() => setDoing(null)} />
      ) : doing === 'stop' ? (
        <StopDevice
          host={host}
          onNo={() => setDoing(null)}
          onRemoved={onRemoved}
          onRetired={onRetired}
        />
      ) : (
        <div className="flex flex-wrap gap-2">
          <Button
            icon={ListChecks}
            aria-label={t('hosts.device.stepsOf', { host: device.name })}
            onClick={onSteps}
          >
            {t('hosts.again.steps')}
          </Button>
          <Button
            icon={Pencil}
            aria-label={t('hosts.device.changeOf', { host: device.name })}
            onClick={() => setDoing('change')}
          >
            {t('hosts.change')}
          </Button>
          <Button variant="danger" onClick={() => setDoing('stop')}>
            {t('hosts.device.stop')}
          </Button>
        </div>
      )}
    </section>
  );
}

function ChangeDevice({ device, onDone }: { device: Device; onDone: () => void }) {
  const { t } = useTranslation();
  const update = useUpdateDevice(device.name);
  const devices = useDevices();
  const flight = useSingleFlight();
  const [draft, setDraft] = useState(() => draftOfDevice(device));
  const [invalid, setInvalid] = useState(false);

  function submit(event: FormEvent) {
    event.preventDefault();
    const wrong = !isAddress(draft.address);
    setInvalid(wrong);
    if (wrong) return;
    flight.run(() => update.mutateAsync(draft, { onSuccess: onDone }));
  }

  const refusal = refusalOfDevice(t, update.error, {
    address: draft.address,
    devices: devices.data,
  });
  return (
    <form onSubmit={submit} className="flex flex-col gap-4" noValidate>
      <DeviceFields
        draft={draft}
        onChange={(change) => setDraft({ ...draft, ...change })}
        invalidAddress={invalid}
      />
      {invalid || refusal !== undefined ? (
        <p role="alert" className="font-semibold text-danger">
          {invalid ? t('hosts.device.addressInvalid') : refusal}
        </p>
      ) : null}
      {update.isError && refusal === undefined ? <ErrorState error={update.error} /> : null}
      <div className="flex flex-wrap gap-2">
        <Button type="submit" variant="primary" loading={flight.busy}>
          {flight.busy ? t('hosts.saving') : t('hosts.device.save')}
        </Button>
        <Button onClick={onDone}>{t('hosts.cancel')}</Button>
      </div>
    </form>
  );
}

function StopDevice({
  host,
  onNo,
  onRemoved,
  onRetired,
}: {
  host: HostSummary;
  onNo: () => void;
  onRemoved: () => void;
  onRetired: (stillAllowed: readonly StillAllowed[]) => void;
}) {
  const { t } = useTranslation();
  const { push } = useToasts();
  const remove = useRemoveDevice(host.name);
  const retire = useRetireHost();
  const flight = useSingleFlight();
  // One that never sent anything leaves nothing, and one that has Fluent Bit too goes on.
  const only = isDevice(host.sources);
  const sent = host.lastSeenAt !== null;
  const error = remove.error ?? retire.error;
  return (
    <div className="flex flex-col gap-3">
      <p role="alert" className="text-fg">
        {t(
          !sent
            ? 'hosts.device.stopNothing'
            : only
              ? 'hosts.device.stopSure'
              : 'hosts.device.stopOther',
        )}
      </p>
      <div className="flex flex-wrap gap-2">
        <Button
          variant="danger"
          loading={flight.busy}
          onClick={() =>
            flight.run(async () => {
              if (sent && only) {
                onRetired((await retire.mutateAsync(host.name)).stillAllowed);
                return;
              }
              await remove.mutateAsync();
              push({ title: t('hosts.device.stopped', { host: host.name }) });
              onRemoved();
            })
          }
        >
          {t('hosts.device.stopYes')}
        </Button>
        <Button autoFocus onClick={onNo}>
          {t('hosts.device.stopNo')}
        </Button>
      </div>
      {error ? <ErrorState error={error} /> : null}
    </div>
  );
}
