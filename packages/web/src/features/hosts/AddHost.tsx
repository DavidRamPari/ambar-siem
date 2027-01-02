/**
 * Add a host (S14): its system, what to collect, its name as its logs carry it, and
 * Centinela's address as the host reaches it. The name is asked last of the three because
 * it depends on the other two: a Windows event, the auth log and the journal can each name
 * the same machine differently (S14b-R03). The answer is a token scoped to that exact
 * name and those sources and the Fluent Bit configuration that uses it, shown once, with
 * the steps to install Fluent Bit from its official page and verify it. Centinela never
 * downloads or runs an installer.
 *
 * Direction D (S50): an assistant in a side panel, opened from "Add a host" at the top
 * right, in the two steps the flow has: describe the host, then install and verify. What sends
 * syslog and takes no Fluent Bit has a form and steps of its own (S65, `AddDevice.tsx`).
 */
import {
  BUILT_IN_WINDOWS_CHANNELS,
  FLUENT_BIT_INSTALL_URL,
  FLUENT_BIT_SERVICE,
  SHIPPER_SOURCES,
  WEB_LOG_SOURCES,
  WINDOWS_CHANNELS,
  fluentBitCommands,
  hostCreateBodySchema,
  windowsAuditCommands,
  type Device,
  type HostCreated,
  type ShipperSystem,
  type SourceType,
  type WebLogSource,
  type WindowsChannel,
} from '@centinela/shared';
import { clsx } from 'clsx';
import { Download, LockKeyhole, Plus } from 'lucide-react';
import { useEffect, useId, useRef, useState, type FormEvent } from 'react';
import { useTranslation } from 'react-i18next';
import { Button } from '../../components/ui/Button';
import { CodeBlock } from '../../components/ui/CodeBlock';
import { CopyTextButton } from '../../components/ui/CopyButton';
import { ExternalLink } from '../../components/ui/ExternalLink';
import { Checkbox, Segmented, TextField } from '../../components/ui/Fields';
import { Drawer, DrawerFooter } from '../../components/ui/Drawer';
import { ErrorState, LoadingState } from '../../components/ui/States';
import { useSingleFlight } from '../../lib/single-flight';
import { downloadText } from '../../lib/download';
import { AddDeviceForm, DeviceSteps } from './AddDevice';
import { Arrival, Commands, Step } from './InstallSteps';
import { useArrival } from './use-arrival';
import { acceptableServerUrl, hostNameCommand, onlyHere, pathsOf, withSource } from './form';
import { useCreateHost, useDevices } from './hooks';
import { WebLogPlaces, type Places } from './WebLogPlaces';

type Invalid = 'name' | 'sources' | 'serverUrl' | WebLogSource;
const isWebLog = (value: unknown): value is WebLogSource =>
  (WEB_LOG_SOURCES as readonly unknown[]).includes(value);

/** The dashboard's own origin is the usual answer: hosts reach Centinela where analysts do. */
function defaultServerUrl(): string {
  return typeof window === 'undefined' ? '' : window.location.origin;
}

/**
 * Nearly any Linux of today has the journal, and many write no auth.log; it brings the same and
 * more. So it goes first and is chosen, and whoever has a machine without systemd changes it (S54).
 */
const LINUX_SOURCES: SourceType[] = ['journald'];
const OFFERED = [...SHIPPER_SOURCES.linux].sort(
  (a, b) => Number(b === 'journald') - Number(a === 'journald'),
);

const STEPS = ['describe', 'install'] as const;

/** What is added: a machine with Fluent Bit, or a device that sends syslog. */
export type What = ShipperSystem | 'device';

/** The assistant's steps, as a list with the current one marked (and the done one ticked). */
function Steps({ current, device }: { current: 0 | 1; device: boolean }) {
  const { t } = useTranslation();
  return (
    <ol className="mt-2.5 grid grid-cols-2 gap-1.5" aria-label={t('hosts.add.stepsLabel')}>
      {STEPS.map((step, index) => (
        <li
          key={step}
          aria-current={index === current ? 'step' : undefined}
          className={clsx(
            'border-t-[3px] pt-1.5 text-caption',
            index === current
              ? 'border-accent font-bold text-fg'
              : index < current
                ? 'border-ok text-ok'
                : 'border-line text-muted',
          )}
        >
          {device ? t(`hosts.device.steps.${step}`) : t(`hosts.add.steps.${step}`)}
        </li>
      ))}
    </ol>
  );
}

interface Created {
  result: HostCreated;
  system: ShipperSystem;
  /** The logs of Windows that were chosen; none for Linux. */
  channels: readonly WindowsChannel[];
}

/** The add-host assistant: the form, then the one-time configuration and how to install it. */
export function AddHostDrawer({
  again,
  first = 'linux',
  onClose,
}: {
  /**
   * One that was added and has not sent anything: its key is made again, and not the host (S54).
   * Or one that was retired and is back (S67).
   */
  again?: string | undefined;
  /** What it was, when that is known. */
  first?: What | undefined;
  onClose: () => void;
}) {
  const { t } = useTranslation();
  const [what, setWhat] = useState<What>(first);
  const [created, setCreated] = useState<Created | null>(null);
  const [added, setAdded] = useState<Device | null>(null);
  const devices = useDevices();
  // Which of the two it was is in the list of the devices.
  const known = devices.data?.items.find(({ name }) => name === again);
  const device = added ?? known;
  const looking = again !== undefined && devices.isPending;
  const step = created || device ? 1 : 0;
  return (
    <Drawer
      narrow
      eyebrow={t('hosts.add.stepOf', { step: step + 1, total: STEPS.length })}
      title={
        again === undefined
          ? t('hosts.add.title')
          : known || what === 'device'
            ? t('hosts.device.connect', { host: again })
            : t('hosts.again.title', { host: again })
      }
      head={<Steps current={step} device={device !== undefined || what === 'device'} />}
      onClose={onClose}
    >
      {looking ? (
        <LoadingState />
      ) : device ? (
        <DeviceSteps device={device} onDone={onClose} />
      ) : created ? (
        <HostReady
          created={created.result}
          system={created.system}
          channels={created.channels}
          onDone={onClose}
        />
      ) : (
        <div className="flex flex-1 flex-col gap-5">
          <p className="text-small text-muted">
            {what === 'device'
              ? t('hosts.device.description')
              : t(again === undefined ? 'hosts.add.description' : 'hosts.again.description')}
          </p>
          {/* Above both forms and not in each: the button that was pressed goes on being there,
              with the focus, when one takes the place of the other (S71). */}
          <Segmented
            label={t('hosts.add.system')}
            options={(['linux', 'windows', 'device'] as const).map((value) => ({
              value,
              label: t(`hosts.add.systems.${value}`),
            }))}
            value={what}
            onChange={setWhat}
          />
          {what === 'device' ? (
            <AddDeviceForm again={again} onCancel={onClose} onAdded={setAdded} />
          ) : (
            <AddHostForm again={again} system={what} onCancel={onClose} onCreated={setCreated} />
          )}
        </div>
      )}
    </Drawer>
  );
}

function AddHostForm({
  again,
  system,
  onCancel,
  onCreated,
}: {
  again: string | undefined;
  /** Which system it is, which is asked for above. */
  system: ShipperSystem;
  onCancel: () => void;
  onCreated: (created: Created) => void;
}) {
  const { t } = useTranslation();
  const create = useCreateHost();
  const flight = useSingleFlight();
  const [name, setName] = useState(again ?? '');
  const [ofLinux, setOfLinux] = useState<SourceType[]>(LINUX_SOURCES);
  const sources: SourceType[] = system === 'windows' ? ['windows_event'] : ofLinux;
  const [places, setPlaces] = useState<Places>({});
  const [channels, setChannels] = useState<WindowsChannel[]>([...BUILT_IN_WINDOWS_CHANNELS]);
  const [serverUrl, setServerUrl] = useState(defaultServerUrl);
  const [invalid, setInvalid] = useState<Invalid | null>(null);
  const sourcesHintId = useId();

  function toggle<T extends string>(list: T[], value: T, checked: boolean): T[] {
    return checked ? [...list, value] : list.filter((item) => item !== value);
  }

  function submit(event: FormEvent) {
    event.preventDefault();
    const paths = pathsOf(sources, places);
    const body = hostCreateBodySchema.safeParse({
      name,
      system,
      sources,
      ...(system === 'windows' ? { channels } : {}),
      ...(paths === undefined ? {} : { paths }),
      serverUrl,
      // With another name it is another host, and the key of the one before is not touched.
      ...(name === again ? { again: true } : {}),
    });
    if (!body.success) {
      const [path, of] = body.error.issues[0]?.path ?? [];
      setInvalid(
        path === 'name' || path === 'serverUrl'
          ? path
          : path === 'paths'
            ? isWebLog(of)
              ? of
              : 'nginx_access'
            : 'sources',
      );
      return;
    }
    if (!acceptableServerUrl(body.data.serverUrl)) {
      setInvalid('serverUrl');
      return;
    }
    setInvalid(null);
    const value = body.data;
    flight.run(() =>
      create.mutateAsync(value, {
        onSuccess: (result) => {
          setName('');
          onCreated({ result, system: value.system, channels: value.channels ?? [] });
        },
      }),
    );
  }

  const serverError = create.error;
  return (
    <form onSubmit={submit} className="flex flex-1 flex-col gap-5" noValidate>
      {system === 'linux' ? (
        // Ticking the journal clears the auth log and the other way round, which nothing
        // announces: the hint that says so is read with the group, not only printed under it.
        <fieldset className="flex flex-col gap-2" aria-describedby={sourcesHintId}>
          <legend className="mb-1 font-semibold text-fg">{t('hosts.add.sources')}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {OFFERED.map((source) => (
              <Checkbox
                key={source}
                label={
                  source === 'journald'
                    ? t('hosts.add.recommended', { source: t(`sources.${source}`) })
                    : t(`sources.${source}`)
                }
                checked={sources.includes(source)}
                onChange={(event) => setOfLinux(withSource(ofLinux, source, event.target.checked))}
              />
            ))}
          </div>
          <p id={sourcesHintId} className="max-w-prose text-small text-muted">
            {t('hosts.add.sourcesHint')}
          </p>
        </fieldset>
      ) : (
        <fieldset className="flex flex-col gap-2" aria-describedby={sourcesHintId}>
          <legend className="mb-1 font-semibold text-fg">{t('hosts.add.channels')}</legend>
          <div className="flex flex-wrap gap-x-5 gap-y-2">
            {WINDOWS_CHANNELS.map((channel) => (
              <Checkbox
                key={channel}
                label={t(`hosts.add.channelNames.${channel}`)}
                checked={channels.includes(channel)}
                onChange={(event) => setChannels(toggle(channels, channel, event.target.checked))}
              />
            ))}
          </div>
          <p id={sourcesHintId} className="max-w-prose text-small text-muted">
            {t('hosts.add.channelsHint')}
          </p>
        </fieldset>
      )}
      <WebLogPlaces
        sources={sources}
        places={places}
        invalid={isWebLog(invalid) ? invalid : undefined}
        onChange={setPlaces}
      />
      {/* The name comes after the system and what to collect: the command under it, and
          the name it prints, depend on both (S14b-R03). */}
      <div className="flex flex-col gap-1.5">
        <TextField
          label={t('hosts.add.name')}
          hint={t(`hosts.add.nameHints.${system}`)}
          value={name}
          onChange={(event) => setName(event.target.value)}
          maxLength={255}
          spellCheck={false}
          autoCapitalize="none"
          autoComplete="off"
          aria-invalid={invalid === 'name' || undefined}
        />
        <p className="text-small text-muted">{t(`hosts.add.nameCommands.${system}`)}</p>
        <CodeBlock text={hostNameCommand(system, sources)} className="bg-code!" />
      </div>
      <TextField
        label={t('hosts.add.serverUrl')}
        hint={
          onlyHere(serverUrl)
            ? t('hosts.add.onlyHere', { host: name.trim() || t('hosts.add.thisHost') })
            : t('hosts.add.serverUrlHint')
        }
        value={serverUrl}
        onChange={(event) => setServerUrl(event.target.value)}
        maxLength={2048}
        spellCheck={false}
        autoCapitalize="none"
        inputMode="url"
        aria-invalid={invalid === 'serverUrl' || undefined}
      />
      {invalid === null ? null : (
        <p role="alert" className="font-semibold text-danger">
          {invalid === 'name'
            ? t('hosts.add.nameInvalid')
            : invalid === 'serverUrl'
              ? t('hosts.add.serverUrlInvalid')
              : isWebLog(invalid)
                ? t('hosts.add.places.invalid')
                : t('hosts.add.sourcesInvalid')}
        </p>
      )}
      {serverError ? <ErrorState error={serverError} /> : null}
      <DrawerFooter>
        <div className="flex flex-wrap justify-between gap-2">
          <Button onClick={onCancel}>{t('hosts.cancel')}</Button>
          <Button type="submit" variant="primary" icon={Plus} loading={flight.busy}>
            {flight.busy ? t('hosts.add.creating') : t('hosts.add.submit')}
          </Button>
        </div>
      </DrawerFooter>
    </form>
  );
}

function HostReady({
  created,
  system,
  channels,
  onDone,
}: {
  created: HostCreated;
  system: ShipperSystem;
  channels: readonly WindowsChannel[];
  onDone: () => void;
}) {
  const { t } = useTranslation();
  const host = created.host.name;
  const { authority } = created;
  const commands = fluentBitCommands(system, channels);
  const audit = system === 'windows' ? windowsAuditCommands(channels) : null;
  const made = useRef<HTMLDivElement>(null);
  const { arrived } = useArrival(host, created.token.id);
  // The form and its button are gone: focus moves to what replaced them.
  useEffect(() => made.current?.focus(), []);
  const sources = created.token.sources.map((source) => t(`sources.${source}`)).join(', ');
  return (
    <div className="flex flex-1 flex-col gap-4">
      <div
        ref={made}
        tabIndex={-1}
        role="status"
        className="flex flex-col gap-0.5 rounded-control border border-line bg-hover px-3 py-2.5 text-small"
      >
        <p className="font-bold text-fg">
          {t(arrived ? 'hosts.ready.sends' : 'hosts.ready.title', { host })}
        </p>
        <p className="text-muted">
          {t(`hosts.add.systems.${system}`)}
          {sources ? `, ${sources}` : ''}. {t('hosts.ready.scoped')}
        </p>
      </div>
      <ol className="flex flex-col gap-4">
        <Step letter="a" title={t('hosts.ready.installTitle')}>
          <span className="text-small">
            <ExternalLink href={FLUENT_BIT_INSTALL_URL[system]}>
              {t('hosts.ready.installLink')}
            </ExternalLink>
          </span>
          <p className="text-small text-muted">{t('hosts.ready.installNote')}</p>
          <p className="text-small text-muted">
            {system === 'windows' ? t('hosts.ready.verifyWindows') : t('hosts.ready.verifyLinux')}
          </p>
        </Step>
        <Step letter="b" title={t('hosts.ready.saveTitle')}>
          <CodeBlock
            text={created.config.text}
            label={t('hosts.ready.config', { host })}
            className="max-h-[14rem] bg-code! text-caption!"
          />
          <div className="flex flex-wrap gap-2">
            <Button
              size="sm"
              icon={Download}
              onClick={() =>
                downloadText(created.config.filename, created.config.text, 'application/yaml')
              }
            >
              {t('hosts.ready.download')}
            </Button>
            <CopyTextButton size="sm" value={created.config.text} label={t('hosts.ready.copy')} />
          </div>
          <p className="flex items-start gap-1.5 text-small text-warn">
            <LockKeyhole aria-hidden="true" strokeWidth={2} className="mt-0.5 size-3.5 shrink-0" />
            {t('hosts.ready.warning')}
          </p>
        </Step>
        <Step letter="c" title={t('hosts.ready.place')}>
          {system === 'windows' ? (
            <p className="text-small text-muted">{t('hosts.ready.asAdministrator')}</p>
          ) : null}
          <Commands text={commands.place} />
        </Step>
        {authority === null ? null : (
          <Step letter="d" title={t('hosts.ready.authorityTitle')}>
            <p className="text-small text-muted">{t('hosts.ready.authorityText')}</p>
            <Button
              size="sm"
              icon={Download}
              className="w-fit"
              onClick={() =>
                downloadText(authority.filename, authority.text, 'application/x-x509-ca-cert')
              }
            >
              {t('hosts.ready.downloadAuthority', { file: authority.filename })}
            </Button>
            <Commands text={commands.authority} />
          </Step>
        )}
        <Step letter={authority === null ? 'd' : 'e'} title={t('hosts.ready.check')}>
          {system === 'windows' ? (
            <p className="text-small text-muted">{t('hosts.ready.checkLogs')}</p>
          ) : null}
          <Commands text={commands.check} />
        </Step>
        <Step letter={authority === null ? 'e' : 'f'} title={t('hosts.ready.service')}>
          <p className="text-small text-muted">
            {t('hosts.ready.serviceText', { service: FLUENT_BIT_SERVICE })}
          </p>
          <Commands text={commands.service} />
          {system === 'windows' ? (
            <p className="text-small text-muted">{t('hosts.ready.serviceMarked')}</p>
          ) : null}
        </Step>
        {audit === null ? null : (
          <Step letter={authority === null ? 'f' : 'g'} title={t('hosts.ready.auditTitle')}>
            <p className="text-small text-muted">
              {[
                channels.includes('security') && t('hosts.ready.auditText'),
                channels.includes('security') &&
                  !channels.includes('sysmon') &&
                  t('hosts.ready.auditPrograms'),
                channels.includes('powershell') && t('hosts.ready.auditScripts'),
              ]
                .filter(Boolean)
                .join(' ')}
            </p>
            <Commands text={audit} />
            <p className="text-small text-muted">{t('hosts.ready.auditDomain')}</p>
          </Step>
        )}
      </ol>
      <Arrival
        host={host}
        token={created.token.id}
        waiting={t('hosts.ready.arrive')}
        refused={t('hosts.ready.arriveRefused', { host })}
      />
      <DrawerFooter>
        <div className="flex justify-end">
          <Button onClick={onDone}>{t('hosts.ready.done')}</Button>
        </div>
      </DrawerFooter>
    </div>
  );
}
