-- Migration 011: each value of an event stored once (S19b, docs/ARCHITECTURE.md §8.6).
--
-- An event's `fields` hold the same value under several names. From here on the ones another
-- name gives are left out when the event is stored and put back when it is read. Events
-- stored before stay as they are, with no version: they are read as they always were.
--
-- fields_version: the rules the event was stored with (`packages/server/src/db/event-fields.ts`);
--   null for an event stored whole.
-- fields_absent: names those rules would add that the event did not have.

-- Up Migration

ALTER TABLE events
  ADD COLUMN fields_version smallint,
  ADD COLUMN fields_absent  text[];

-- Down Migration

-- An older version reads `fields` as it finds them, so every event stored once gets its
-- names back. These are the rules of version 1, the only one there is: a later version of
-- the rules comes with a migration that goes down on its own.
CREATE TEMP TABLE field_rules (
  name       text NOT NULL,
  how        text NOT NULL,
  origin     text NOT NULL,
  only_with  text,
  sources    text[]
) ON COMMIT DROP;
INSERT INTO field_rules (name, how, origin, only_with, sources) VALUES
  ('host.name', 'same', '@host', NULL, NULL),
  ('event.action', 'same', '@action', NULL, NULL),
  ('event.outcome', 'same', '@outcome', NULL, NULL),
  ('event.category', 'same', '@category', NULL, NULL),
  ('user.name', 'same', '@user', NULL, NULL),
  ('source.ip', 'same', '@srcIp', NULL, NULL),
  ('source.port', 'same', '@srcPort', NULL, NULL),
  ('source.address', 'same', '@srcIp', NULL, '{linux_auth,nginx_access,apache_access}'),
  ('c-ip', 'same', '@srcIp', NULL, '{nginx_access,apache_access}'),
  ('cs-username', 'same', '@user', NULL, '{nginx_access,apache_access}'),
  ('http.request.method', 'same', 'cs-method', NULL, '{nginx_access,apache_access}'),
  ('url.path', 'same', 'cs-uri-stem', NULL, '{nginx_access,apache_access}'),
  ('url.original', 'same', 'cs-uri-stem', NULL, '{nginx_access,apache_access}'),
  ('url.query', 'same', 'cs-uri-query', NULL, '{nginx_access,apache_access}'),
  ('http.version', 'base', 'cs-version', NULL, '{nginx_access,apache_access}'),
  ('http.response.status_code', 'same', 'sc-status', NULL, '{nginx_access,apache_access}'),
  ('http.response.body.bytes', 'same', 'sc-bytes', NULL, '{nginx_access,apache_access}'),
  ('http.request.referrer', 'same', 'cs-referer', NULL, '{nginx_access,apache_access}'),
  ('user_agent.original', 'same', 'cs-user-agent', NULL, '{nginx_access,apache_access}'),
  ('Computer', 'same', '@host', 'EventID', '{sysmon,windows_event,sysmon_linux,journald}'),
  ('SourceIp', 'same', '@srcIp', 'Initiated', '{sysmon,windows_event,sysmon_linux,journald}'),
  ('event.code', 'text', 'EventID', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('event.provider', 'same', 'Provider_Name', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.executable', 'same', 'Image', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.name', 'base', 'Image', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.pid', 'number', 'ProcessId', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.command_line', 'same', 'CommandLine', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.parent.executable', 'same', 'ParentImage', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.parent.name', 'base', 'ParentImage', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.parent.pid', 'number', 'ParentProcessId', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('process.parent.command_line', 'same', 'ParentCommandLine', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('destination.ip', 'same', 'DestinationIp', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('destination.port', 'number', 'DestinationPort', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('destination.domain', 'same', 'DestinationHostname', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('network.transport', 'lower', 'Protocol', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('file.path', 'same', 'TargetFilename', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('file.name', 'base', 'TargetFilename', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('dll.path', 'same', 'ImageLoaded', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('dll.name', 'base', 'ImageLoaded', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('registry.path', 'same', 'TargetObject', NULL, '{sysmon,windows_event,sysmon_linux,journald}'),
  ('winlog.channel', 'same', 'Channel', NULL, '{sysmon,windows_event}'),
  ('IpAddress', 'same', '@srcIp', 'IpPort', '{sysmon,windows_event}'),
  ('User', 'same', '@user', 'EventID', '{sysmon_linux,journald}'),
  ('log.syslog.hostname', 'same', '@host', NULL, '{syslog}'),
  ('log.syslog.appname', 'same', 'process.name', NULL, '{syslog}'),
  ('log.syslog.procid', 'text', 'process.pid', NULL, '{syslog}'),
  ('srcip', 'same', '@srcIp', NULL, '{fortigate}'),
  ('srcport', 'text', '@srcPort', NULL, '{fortigate}'),
  ('user', 'same', '@user', NULL, '{fortigate}'),
  ('destination.ip', 'same', 'dstip', NULL, '{fortigate}'),
  ('destination.port', 'number', 'dstport', NULL, '{fortigate}'),
  ('observer.name', 'same', 'devname', NULL, '{fortigate}'),
  ('observer.serial_number', 'same', 'devid', NULL, '{fortigate}');

UPDATE events AS e
   SET fields = e.fields || coalesce((
     SELECT jsonb_object_agg(r.name, made.value)
       FROM field_rules AS r
       CROSS JOIN LATERAL (
         SELECT CASE r.origin
                  WHEN '@host' THEN to_jsonb(e.host)
                  WHEN '@action' THEN to_jsonb(e.action)
                  WHEN '@outcome' THEN to_jsonb(e.outcome)
                  WHEN '@category' THEN to_jsonb(e.category)
                  WHEN '@user' THEN to_jsonb(e.user_name)
                  WHEN '@srcPort' THEN to_jsonb(e.src_port)
                  WHEN '@srcIp' THEN CASE WHEN family(e.src_ip) = 4 THEN to_jsonb(host(e.src_ip)) END
                  ELSE nullif(e.fields -> r.origin, 'null'::jsonb)
                END AS value
       ) AS origin
       CROSS JOIN LATERAL (
         SELECT origin.value #>> '{}' AS text,
                jsonb_typeof(origin.value) = 'string' AS is_text,
                CASE WHEN jsonb_typeof(origin.value) = 'number' THEN
                  origin.value::numeric = trunc(origin.value::numeric)
                  AND abs(origin.value::numeric) <= 9007199254740991
                END AS is_whole
       ) AS form
       CROSS JOIN LATERAL (
         SELECT CASE
                  WHEN r.how = 'same' THEN origin.value
                  WHEN r.how = 'text' AND form.is_whole THEN to_jsonb(form.text)
                  WHEN r.how = 'number' AND form.is_whole THEN origin.value
                  WHEN r.how = 'number' AND form.is_text AND form.text ~ '^(0|[1-9][0-9]{0,14})$'
                    THEN to_jsonb(form.text::numeric)
                  WHEN r.how = 'lower' AND form.is_text AND form.text !~ '[^\x01-\x7f]'
                    THEN to_jsonb(translate(form.text, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
                                            'abcdefghijklmnopqrstuvwxyz'))
                  WHEN r.how = 'base' AND form.is_text
                    THEN to_jsonb(regexp_replace(form.text, '^.*[/\\]', ''))
                END AS value
       ) AS made
      WHERE (r.sources IS NULL OR e.source = ANY (r.sources))
        AND (r.only_with IS NULL OR e.fields ? r.only_with)
        AND NOT e.fields ? r.name
        AND NOT r.name = ANY (coalesce(e.fields_absent, '{}'))
        AND made.value IS NOT NULL
   ), '{}'::jsonb)
 WHERE e.fields_version IS NOT NULL;

ALTER TABLE events
  DROP COLUMN fields_absent,
  DROP COLUMN fields_version;
