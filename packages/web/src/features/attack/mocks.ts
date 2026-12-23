/**
 * What arrives, in the mocks (S29): an office whose Windows hosts send their own logs and not
 * Sysmon, and whose Linux servers run neither ClamAV nor Guacamole nor vsftpd. The numbers are
 * those of the repository's rules when this was written.
 */
import type { CoverageResponse, RuleMeta } from '@centinela/shared';

const NOT_INSTALLED: ReadonlySet<string> = new Set(['clamav', 'guacamole', 'vsftpd']);

/** Whether a rule of the fixtures has nothing to look at. */
export const mockWaits = ({
  logsource,
  supported,
}: Pick<RuleMeta, 'logsource' | 'supported'>): boolean =>
  supported && logsource?.service !== undefined && NOT_INSTALLED.has(logsource.service);

const windows = (category: string) => ({ product: 'windows', category });
const linux = (service: string) => ({ product: 'linux', service });

export const MOCK_COVERAGE: CoverageResponse = {
  rules: { enabled: 3088, waiting: 2540 },
  techniques: { withRules: 388, seen: 214 },
  feeds: [
    {
      feed: 'windows_sysmon',
      ...{ rules: 2196, waiting: 2196, techniques: 151, arrives: false },
      machines: { sending: 0, without: 2 },
      missing: [
        { logsource: windows('process_creation'), rules: 1368 },
        { logsource: windows('registry_set'), rules: 222 },
      ],
    },
    {
      feed: 'windows_security',
      ...{ rules: 1537, waiting: 1368, techniques: 96, arrives: true },
      machines: { sending: 2, without: 0 },
      missing: [{ logsource: windows('process_creation'), rules: 1368 }],
    },
    {
      feed: 'windows_powershell',
      ...{ rules: 169, waiting: 169, techniques: 1, arrives: false },
      machines: { sending: 0, without: 2 },
      missing: [{ logsource: windows('ps_script'), rules: 169 }],
    },
    {
      feed: 'linux_sysmon',
      ...{ rules: 180, waiting: 164, techniques: 14, arrives: false },
      machines: { sending: 0, without: 5 },
      missing: [{ logsource: { product: 'linux', category: 'process_creation' }, rules: 143 }],
    },
    {
      feed: 'fortigate',
      ...{ rules: 83, waiting: 83, techniques: 9, arrives: false },
      machines: { sending: 0, without: 0 },
      missing: [{ logsource: { category: 'proxy' }, rules: 55 }],
    },
    {
      feed: 'm365',
      ...{ rules: 9, waiting: 9, techniques: 0, arrives: false },
      machines: { sending: 0, without: 0 },
      missing: [{ logsource: { product: 'm365', service: 'audit' }, rules: 9 }],
    },
    {
      feed: 'windows_channels',
      ...{ rules: 212, waiting: 6, techniques: 0, arrives: true },
      machines: { sending: 2, without: 0 },
      missing: ['applocker', 'dns-server', 'ldap', 'openssh'].map((service, index) => ({
        logsource: { product: 'windows', service },
        rules: index < 2 ? 2 : 1,
      })),
    },
    {
      feed: 'linux_logs',
      ...{ rules: 36, waiting: 3, techniques: 0, arrives: true },
      machines: { sending: 5, without: 0 },
      missing: [...NOT_INSTALLED].map((service) => ({ logsource: linux(service), rules: 1 })),
    },
    {
      feed: 'web_access',
      ...{ rules: 91, waiting: 0, techniques: 0, arrives: true },
      machines: { sending: 1, without: 0 },
      missing: [],
    },
  ],
  unknown: 0,
};
