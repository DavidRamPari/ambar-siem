/**
 * Add what sends syslog (S65): a firewall, a switch, or a machine on which nothing can be
 * installed. What it is, what to call it and the address that it sends from; then what to write
 * in it, and whether its first messages are here. The collector of the installation takes them.
 * It is off until somebody asks for it on the server, so the first step says how to turn it on,
 * and sees by itself when it is.
 *
 * What arrives from an address that is of no device is shown too: a firewall has many, and the
 * one that it sends from may not be the one that somebody wrote.
 */
import { deviceCreateBodySchema, type Device, type DeviceList } from '@centinela/shared';
import { CircleCheck, Plus } from 'lucide-react';
import { useEffect, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { DescriptionList } from '../../components/ui/DescriptionList';
import { DrawerFooter } from '../../components/ui/Drawer';
import { TextField } from '../../components/ui/Fields';
import { ErrorState } from '../../components/ui/States';
import { useToasts } from '../../components/ui/toast-context';
import { useFormat } from '../../lib/format';
import { useSingleFlight } from '../../lib/single-flight';
import { DeviceFields } from './DeviceFields';
import { Arrival, Commands, Step } from './InstallSteps';
import { ARRIVAL_MS } from './use-arrival';
import {
  RSYSLOG_FILE,
  SYSLOG_CHECK,
  SYSLOG_ON,
  fortigateCommands,
  mikrotikCommands,
  ownServer,
  rsyslogConfiguration,
} from './device-commands';
import { newDevice, refusalOfDevice, type DeviceDraft } from './device-draft';
import { openedOnlyHere } from './form';
import { useCreateDevice, useDevices, useHosts, useUpdateDevice } from './hooks';

export function AddDeviceForm({
  again = '',
  onCancel,
  onAdded,
}: {
  /** The name of one that was retired and is back (S67). */
  again?: string | undefined;
  onCancel: () => void;
  onAdded: (device: Device) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateDevice();
  const devices = useDevices();
  const flight = useSingleFlight();
  const [name, setName] = useState(again);
  const [draft, setDraft] = useState(newDevice);
  const [invalid, setInvalid] = useState<'name' | 'address' | null>(null);

  function submit(event: FormEvent) {
    event.preventDefault();
    const body = deviceCreateBodySchema.safeParse({ name, ...draft });
    if (!body.success) {
      setInvalid(body.error.issues[0]?.path[0] === 'name' ? 'name' : 'address');
      return;
    }
    setInvalid(null);
    flight.run(() => create.mutateAsync(body.data, { onSuccess: onAdded }));
  }

  const refusal = refusalOfDevice(t, create.error, {
    address: draft.address,
    devices: devices.data,
  });
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      <DeviceFields
        draft={draft}
        onChange={(change: Partial<DeviceDraft>) => setDraft({ ...draft, ...change })}
        invalidAddress={invalid === 'address'}
      >
        <TextField
          label={t('hosts.device.name')}
          hint={t('hosts.device.nameHint')}
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={255}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          aria-invalid={invalid === 'name' || undefined}
        />
      </DeviceFields>
      {invalid === null && refusal === undefined ? null : (
        <p role="alert" className="font-semibold text-danger">
          {invalid === 'name'
            ? t('hosts.add.nameInvalid')
            : invalid === 'address'
              ? t('hosts.device.addressInvalid')
              : refusal}
        </p>
      )}
      {create.isError && refusal === undefined ? <ErrorState error={create.error} /> : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onCancel}>{t('hosts.cancel')}</Button>
          <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
            {flight.busy ? t('hosts.device.adding') : t('hosts.device.submit')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

/** What there is to do for a device to send, and whether it does. */
export function DeviceSteps({ device, onDone }: { device: Device; onDone: () => void }) {
  const { t } = useTranslation();
  const known = useDevices(ARRIVAL_MS).data;
  // It may get another address right here.
  const now = known?.items.find(({ name }) => name === device.name) ?? device;
  const sends = useHosts(ARRIVAL_MS).data?.items.some(
    ({ name, status, eventsLast24h }) =>
      name === device.name && status !== 'waiting' && eventsLast24h > 0,
  );
  const made = useRef<HTMLDivElement>(null);
  // The form and its button are gone: focus moves to what replaced them.
  useEffect(() => made.current?.focus(), []);
  return (
    <div className="flex flex-1 flex-col gap-4">
      <div
        ref={made}
        tabIndex={-1}
        role="status"
        className="flex flex-col gap-0.5 rounded-control border border-line bg-hover px-3 py-2.5 text-small"
      >
        <p className="font-bold text-fg">
          {sends ? now.name : t('hosts.device.ready', { host: now.name })}
        </p>
        <p className="text-muted">
          {t('hosts.device.from', {
            kind: t(`hosts.device.kinds.${now.kind}`),
            address: now.address,
          })}
        </p>
      </div>
      <ol className="flex flex-col gap-4">
        {known === undefined ? null : <CollectorStep collector={known.collector} />}
        <Step letter="b" title={t('hosts.device.sendTitle', { host: now.name })}>
          <HowToSend device={now} port={known?.collector.port ?? 514} />
          <p className="text-small text-muted">{t('hosts.device.clear')}</p>
        </Step>
      </ol>
      {known?.collector.unheard.includes(now.name) ? <Unheard device={now} /> : null}
      <Arrival
        host={now.name}
        waiting={t('hosts.device.arrive')}
        refused={t('hosts.device.arriveRefused', { host: now.name })}
        meanwhile={<Others device={now} refused={known?.collector.refused ?? []} />}
      />
      <DrawerFooter>
        <div className="flex justify-end">
          <Button onClick={onDone}>{t('hosts.ready.done')}</Button>
        </div>
      </DrawerFooter>
    </div>
  );
}

/** Why nothing of a device is going to arrive, whatever it sends. */
export function Unheard({ device }: { device: Device }) {
  const { t } = useTranslation();
  const byIpv6 = device.address.includes(':');
  return (
    <div className="flex flex-col gap-2 text-small">
      <p role="status" className="text-warn">
        {t(byIpv6 ? 'hosts.device.unheardIpv6' : 'hosts.device.unheard', { host: device.name })}
      </p>
      {byIpv6 ? null : <Commands text={SYSLOG_CHECK} />}
    </div>
  );
}

/** Whether there is somebody to take what it sends, and if not, what to do about it. */
function CollectorStep({ collector }: { collector: DeviceList['collector'] }) {
  const { t } = useTranslation();
  const format = useFormat();
  const { on, working, lastSeenAt, port } = collector;
  if (on && working) {
    return (
      <Step letter="a" title={t('hosts.device.onTitle')}>
        <p role="status" className="flex items-start gap-1.5 text-small text-muted">
          <CircleCheck
            aria-hidden="true"
            strokeWidth={2}
            className="mt-0.5 size-4 shrink-0 text-ok"
          />
          {t('hosts.device.onText', { port })}
        </p>
      </Step>
    );
  }
  if (on) {
    return (
      <Step letter="a" title={t('hosts.device.quietTitle')}>
        <p className="text-small text-warn">
          {lastSeenAt === null
            ? t('hosts.device.quietNever')
            : t('hosts.device.quietText', { when: format.relative(lastSeenAt) })}
        </p>
        <Commands text={SYSLOG_CHECK} />
      </Step>
    );
  }
  return (
    <Step letter="a" title={t('hosts.device.offTitle')}>
      <p className="text-small text-muted">{t('hosts.device.offText')}</p>
      <Commands text={SYSLOG_ON} />
      <p className="text-small text-muted">{t('hosts.device.offThen')}</p>
    </Step>
  );
}

function HowToSend({ device, port }: { device: Device; port: number }) {
  const { t } = useTranslation();
  const { name, kind, address } = device;
  const target = { server: ownServer(), port };
  const onlyHere = openedOnlyHere() ? (
    <p className="text-small text-warn">
      {t('hosts.device.onlyHere', { server: target.server, host: name })}
    </p>
  ) : null;
  if (kind === 'fortigate') {
    return (
      <>
        <p className="text-small text-muted">{t('hosts.device.inConsole')}</p>
        <Commands text={fortigateCommands(target, address)} />
        {onlyHere}
        <p className="text-small text-warn">{t('hosts.device.inConsoleOther')}</p>
      </>
    );
  }
  if (kind === 'mikrotik') {
    return (
      <>
        <p className="text-small text-muted">{t('hosts.device.inTerminal')}</p>
        <Commands text={mikrotikCommands(target, address)} />
        {onlyHere}
      </>
    );
  }
  return (
    <>
      <p className="text-small text-muted">{t('hosts.device.inItsPage')}</p>
      <DescriptionList
        className="text-small"
        items={[
          {
            term: t('hosts.device.server'),
            value: <span className="font-mono">{target.server}</span>,
          },
          { term: t('hosts.device.port'), value: <span className="font-mono">{port}</span> },
          { term: t('hosts.device.protocol'), value: t('hosts.device.protocolValue') },
          { term: t('hosts.device.format'), value: t('hosts.device.formatValue') },
        ]}
      />
      {onlyHere}
      {kind === 'linux' ? (
        <>
          <p className="text-small text-muted">
            {t('hosts.device.rsyslog', { file: RSYSLOG_FILE })}
          </p>
          <Commands text={rsyslogConfiguration(target)} />
        </>
      ) : null}
    </>
  );
}

/** Who else sends something, each of them to be taken for this device. */
function Others({
  device,
  refused,
}: {
  device: Device;
  refused: DeviceList['collector']['refused'];
}) {
  const { t } = useTranslation();
  const format = useFormat();
  const { push } = useToasts();
  const update = useUpdateDevice(device.name);
  const flight = useSingleFlight();
  const docker = refused.find((one) => one.docker === true);
  const devices = refused.filter((one) => one !== docker);
  // Whoever took it for the device would have all that arrives in that way as one.
  const fromDocker =
    docker === undefined ? null : (
      <p className="text-small text-warn [overflow-wrap:anywhere]">
        {t('hosts.device.fromDocker', { address: docker.address, host: device.name })}
      </p>
    );
  if (devices.length === 0) return fromDocker;
  return (
    <>
      {fromDocker}
      <section
        aria-label={t('hosts.device.others', { host: device.name })}
        className="flex flex-col gap-2 rounded-control border border-line bg-hover px-3 py-2.5 text-small"
      >
        <p className="text-fg">{t('hosts.device.others', { host: device.name })}</p>
        <ul className="flex flex-col gap-1.5">
          {devices.slice(0, SHOWN_AT_ONCE).map(({ address, lastSeenAt }) => (
            <li
              key={address}
              className="flex flex-wrap items-center justify-between gap-x-3 gap-y-1"
            >
              <span className="min-w-0 text-muted">
                <span className="font-mono text-fg [overflow-wrap:anywhere]">{address}</span>,{' '}
                {format.relative(lastSeenAt)}
              </span>
              <Button
                size="sm"
                aria-label={t('hosts.device.useOf', { address })}
                loading={flight.busy && update.variables?.address === address}
                onClick={() =>
                  flight.run(async () => {
                    await update.mutateAsync({ address });
                    push({ title: t('hosts.device.moved', { host: device.name, address }) });
                  })
                }
              >
                {t('hosts.device.use')}
              </Button>
            </li>
          ))}
        </ul>
        {update.isError ? <ErrorState error={update.error} /> : null}
      </section>
    </>
  );
}

/** The last ones: whoever looks for one has just told it to send. */
const SHOWN_AT_ONCE = 5;
