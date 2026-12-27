/** What a device that sends syslog is and where it sends from (S65), to add one or to change it. */
import { DEVICE_KINDS } from '@centinela/shared';
import { useId, useMemo, type ReactNode } from 'react';
import { useTranslation } from 'react-i18next';
import { Segmented, SelectField, TextField } from '../../components/ui/Fields';
import { timeZonesWith } from '../../lib/time-zone';
import type { DeviceDraft } from './device-draft';

export function DeviceFields({
  draft,
  onChange,
  invalidAddress,
  children,
}: {
  draft: DeviceDraft;
  onChange: (change: Partial<DeviceDraft>) => void;
  invalidAddress: boolean;
  /** Its name, which is asked for once. */
  children?: ReactNode;
}) {
  const { t } = useTranslation();
  const zones = useMemo(() => timeZonesWith(draft.timezone), [draft.timezone]);
  const zoneHintId = useId();
  return (
    <>
      <div className="flex flex-col gap-1.5">
        <Segmented
          label={t('hosts.device.kind')}
          options={DEVICE_KINDS.map((value) => ({
            value,
            label: t(`hosts.device.kinds.${value}`),
          }))}
          value={draft.kind}
          onChange={(kind) => onChange({ kind })}
        />
        {/* It changes with what is chosen, and whoever does not see it has to hear it. */}
        <p role="status" className="text-small text-muted">
          {t(`hosts.device.kindHints.${draft.kind}`)}
        </p>
      </div>
      {children}
      <TextField
        label={t('hosts.device.address')}
        hint={t('hosts.device.addressHint')}
        value={draft.address}
        onChange={(event) => onChange({ address: event.target.value })}
        maxLength={64}
        mono
        spellCheck={false}
        autoCapitalize="none"
        autoComplete="off"
        aria-invalid={invalidAddress || undefined}
      />
      {/* A FortiGate says in each message at what time it was, wherever it is. */}
      {draft.kind === 'fortigate' ? null : (
        <div className="flex flex-col gap-1.5">
          <SelectField
            label={t('hosts.device.timezone')}
            value={draft.timezone}
            onChange={(event) => onChange({ timezone: event.target.value })}
            options={zones.map((value) => ({ value, label: value }))}
            aria-describedby={zoneHintId}
          />
          <p id={zoneHintId} className="text-small text-muted">
            {t('hosts.device.timezoneHint')}
          </p>
        </div>
      )}
    </>
  );
}
