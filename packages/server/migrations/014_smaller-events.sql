-- Migration 014: less disk for each event (S20b, docs/ARCHITECTURE.md §8.6 and §8.7).
--
-- 1. The names of the fields are stored as codes from here on (version 2 of `fields`,
--    `packages/server/src/db/event-fields.ts`). The events there are stay as they are, with
--    the version they have.
-- 2. The source, the host and the action of an event are words of `events_words`, which finds
--    them as fast as an index of their own did.

-- Up Migration

-- The fields of an event with their names, for whoever writes SQL by hand:
--   SELECT named_fields(fields, fields_version)->>'Image' FROM events
-- The code of a name is its place in this list, from 0 and in base 16, after a ~.
CREATE FUNCTION named_fields(fields jsonb, version smallint)
RETURNS jsonb LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
  SELECT CASE WHEN version = 2 THEN (
    SELECT coalesce(jsonb_object_agg(coalesce(known.name, f.key), f.value), '{}')
      FROM jsonb_each(fields) AS f
      LEFT JOIN unnest('{
    process.name, cs-method, cs-uri-stem, cs-uri-query, cs-version, sc-status, sc-bytes,
    cs-referer, cs-user-agent, http.request.time, process.pid, EventID, ProcessId, Image,
    CommandLine, Channel, Provider_Name, RuleName, UtcTime, ProcessGuid, CurrentDirectory, User,
    user.domain, user.id, LogonId, LogonGuid, Hashes, ParentProcessId, ParentProcessGuid,
    ParentImage, ParentCommandLine, ParentUser, SubjectUserSid, SubjectUserName,
    SubjectDomainName, SubjectLogonId, FileVersion, Description, Product, Company,
    OriginalFileName, TerminalSessionId, IntegrityLevel, TargetFilename, CreationUtcTime,
    EventType, TargetObject, Details, Protocol, Initiated, SourceIsIpv6, SourceIp,
    SourceHostname, SourcePort, SourcePortName, DestinationIsIpv6, DestinationIp,
    DestinationHostname, DestinationPort, DestinationPortName, network.direction, ImageLoaded,
    Signed, Signature, SignatureStatus, QueryName, QueryStatus, QueryResults, dns.question.name,
    SourceProcessGUID, SourceProcessGuid, SourceProcessId, SourceThreadId, SourceImage,
    SourceUser, TargetProcessGUID, TargetProcessGuid, TargetProcessId, TargetImage, TargetUser,
    GrantedAccess, CallTrace, NewThreadId, StartAddress, StartModule, StartFunction, PipeName,
    PreviousCreationUtcTime, IsExecutable, Archived, Hash, Contents, Configuration,
    ConfigurationFileHash, TargetUserSid, TargetUserName, TargetDomainName, TargetLogonId,
    TargetLogonGuid, TargetServerName, TargetInfo, TargetSid, LogonType, LogonProcessName,
    AuthenticationPackageName, WorkstationName, TransmittedServices, LmPackageName, KeyLength,
    IpAddress, IpPort, ProcessName, ImpersonationLevel, RestrictedAdminMode,
    RemoteCredentialGuard, VirtualAccount, ElevatedToken, TargetOutboundUserName,
    TargetOutboundDomainName, TargetLinkedLogonId, PrivilegeList, Status, SubStatus,
    FailureReason, NewProcessId, NewProcessName, TokenElevationType, ParentProcessName,
    MandatoryLabel, ServiceName, ServiceSid, ServiceFileName, ServiceType, ServiceStartType,
    ServiceAccountName, TicketOptions, TicketEncryptionType, PreAuthType, TaskName, TaskContent,
    ObjectServer, ObjectType, ObjectName, HandleId, AccessMask, AccessList, AccessReason,
    ShareName, ShareLocalPath, RelativeTargetName, MemberName, MemberSid, SamAccountName,
    UserPrincipalName, group.name, group.domain, group.id, process.executable,
    process.command_line, process.parent.command_line, Path, MessageNumber, MessageTotal,
    ScriptBlockText, ScriptBlockId, log.syslog.priority, log.syslog.facility.code,
    log.syslog.facility.name, log.syslog.severity.code, log.syslog.severity.name,
    log.syslog.version, log.syslog.msgid, log.syslog.structured_data, journald.pid,
    journald.uid, journald.gid, journald.cursor, journald.process.name,
    journald.process.executable, journald.process.command_line, systemd.unit, systemd.transport,
    session.service, session.id, ssh.method, ssh.invalid_user, sudo.command, sudo.target_user,
    sudo.tty, sudo.pwd, source.ip, source.address, c-ip, destination.ip, destination.port,
    network.transport, url.original, url.query_decoded, date, time, devname, devid, logid, type,
    subtype, level, vd, eventtime, tz, srcip, srcport, srcintf, srcintfrole, dstip, dstport,
    dstintf, dstintfrole, sessionid, proto, action, policyid, policytype, service, trandisp,
    duration, sentbyte, rcvdbyte, sentpkt, rcvdpkt, appcat, srccountry, dstcountry, msg, user,
    group, ui, status, reason, logdesc, observer.vendor, observer.product, CreationTime, Id,
    Operation, OrganizationId, organization.id, RecordType, ResultStatus, UserKey, UserType,
    Version, Workload, UserId, event.provider, event.code, ObjectId, ClientIP, ClientIPAddress,
    ActorIpAddress, AppId, ClientAppId, ApplicationId, ExternalAccess, OrganizationName,
    OriginatingServer, TokenTenantId, AzureActiveDirectoryEventType, ActorContextId,
    InterSystemsId, IntraSystemId, SupportTicketId, TargetContextId, SessionId, AppPoolName,
    CorrelationID, RequestId, ErrorNumber, ResultStatusDetail, UserAgent, RequestType,
    MailboxGuid, MailboxOwnerSid, MailboxOwnerUPN, LogonUserSid, InternalLogonType,
    ClientInfoString, user.target.name
      }'::text[]) WITH ORDINALITY AS known(name, place)
        ON f.key = '~' || to_hex(known.place - 1)
  ) ELSE fields END
$$;

-- As migration 012 made it, with the codes of the long values of a web log. For the events
-- there are it gives what it gave, so the index is right as it is.
CREATE OR REPLACE FUNCTION event_words(
  source text, host text, category text, action text, outcome text, user_name text, src_ip inet,
  src_port integer, message text, fields jsonb)
RETURNS tsvector LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE COST 2000 AS $$
DECLARE
  web boolean := source IN ('nginx_access', 'apache_access');
  said text;
  named text[];
BEGIN
  -- The long values of a web log are in its line as they are, so they are not read twice,
  -- unless the line was cut (at 8,192 characters) and does not hold them all.
  said := jsonb_path_query_array(
    CASE WHEN web AND octet_length(message) < 8192
      THEN fields - '{cs-user-agent,cs-referer,cs-uri-stem,cs-uri-query,url.original,
                      ~8,~7,~2,~3,~c4}'::text[]
      ELSE fields END, '$.*')::text;
  IF position('\' IN said) > 0 THEN
    -- Written as JSON, a line break is \n: its letter is not part of the next word.
    said := regexp_replace(said, '\\(?:["\\/bfnrt]|u[0-9a-f]{4})', ' ', 'g');
  END IF;
  said := concat_ws(' ', message, host, user_name, host(src_ip), src_port, source, category,
                    action, outcome, said);
  said := replace(replace(replace(replace(replace(replace(replace(
          replace(replace(replace(replace(replace(replace(replace(said,
            '/', ' '), '.', ' '), '-', ' '), '_', ' '), '@', ' '), ':', ' '), '<', ' '),
            '&', ' '), '+', ' '), '~', ' '), '#', ' '), '%', ' '), '?', ' '), '=', ' ');
  IF octet_length(said) > 2046 THEN
    -- PostgreSQL leaves out a word of more than 2,046 bytes. In pieces, its beginning is found.
    said := regexp_replace(said, '([[:alnum:]]{200})(?=[[:alnum:]])', '\1 ', 'g');
  END IF;
  -- The values with no letter and no longer number, by the name of their field. Those of a web
  -- log are found by their words, and search-sql.ts knows these names.
  IF NOT web OR fields - '{process.name,cs-method,cs-uri-stem,cs-uri-query,cs-version,sc-status,
        sc-bytes,cs-referer,cs-user-agent,http.request.time,url.original,url.query_decoded,c-ip,
        source.ip,source.address,
        ~0,~1,~2,~3,~4,~5,~6,~7,~8,~9,~c4,~c5,~c0,~be,~bf}'::text[] <> '{}' THEN
    SELECT array_agg(f.key || '=' || f.value) INTO named FROM jsonb_each_text(fields) AS f
     WHERE length(f.value) <= 45 AND f.value !~ '[[:alpha:]]|[0-9]{4}'
       AND octet_length(f.key) <= 200;
  END IF;
  IF said !~ '[^ -~]' THEN
    -- Only ASCII: the words are what is left between its marks. The parser would take twice as
    -- long to say the same, but for 1e5abc, which it parts after the number.
    said := replace(replace(replace(replace(replace(replace(replace(replace(replace(
            replace(replace(replace(replace(replace(replace(replace(replace(replace(said,
              '"', ' '), '''', ' '), '(', ' '), ')', ' '), '[', ' '), ']', ' '), '{', ' '),
              '}', ' '), ',', ' '), ';', ' '), '>', ' '), '|', ' '), '\', ' '), '!', ' '),
              '*', ' '), '$', ' '), '^', ' '), '`', ' ');
    RETURN array_to_tsvector(array_remove(string_to_array(lower(said), ' '), '') || named);
  END IF;
  RETURN to_tsvector('pg_catalog.simple', said) || coalesce(array_to_tsvector(named), '');
END
$$;

DROP INDEX events_source_ts_idx, events_host_lower_ts_idx, events_action_ts_idx;

-- Down Migration

-- The version before reads no codes.
UPDATE events SET fields = named_fields(fields, fields_version), fields_version = 1
 WHERE fields_version = 2;
DROP FUNCTION named_fields(jsonb, smallint);
CREATE OR REPLACE FUNCTION event_words(
  source text, host text, category text, action text, outcome text, user_name text, src_ip inet,
  src_port integer, message text, fields jsonb)
RETURNS tsvector LANGUAGE plpgsql IMMUTABLE PARALLEL SAFE COST 2000 AS $$
DECLARE
  web boolean := source IN ('nginx_access', 'apache_access');
  said text;
  named text[];
BEGIN
  -- The long values of a web log are in its line as they are, so they are not read twice,
  -- unless the line was cut (at 8,192 characters) and does not hold them all.
  said := jsonb_path_query_array(
    CASE WHEN web AND octet_length(message) < 8192
      THEN fields - '{cs-user-agent,cs-referer,cs-uri-stem,cs-uri-query,url.original}'::text[]
      ELSE fields END, '$.*')::text;
  IF position('\' IN said) > 0 THEN
    -- Written as JSON, a line break is \n: its letter is not part of the next word.
    said := regexp_replace(said, '\\(?:["\\/bfnrt]|u[0-9a-f]{4})', ' ', 'g');
  END IF;
  said := concat_ws(' ', message, host, user_name, host(src_ip), src_port, source, category,
                    action, outcome, said);
  said := replace(replace(replace(replace(replace(replace(replace(
          replace(replace(replace(replace(replace(replace(replace(said,
            '/', ' '), '.', ' '), '-', ' '), '_', ' '), '@', ' '), ':', ' '), '<', ' '),
            '&', ' '), '+', ' '), '~', ' '), '#', ' '), '%', ' '), '?', ' '), '=', ' ');
  IF octet_length(said) > 2046 THEN
    -- PostgreSQL leaves out a word of more than 2,046 bytes. In pieces, its beginning is found.
    said := regexp_replace(said, '([[:alnum:]]{200})(?=[[:alnum:]])', '\1 ', 'g');
  END IF;
  -- The values with no letter and no longer number, by the name of their field. Those of a web
  -- log are found by their words, and search-sql.ts knows these names.
  IF NOT web OR fields - '{process.name,cs-method,cs-uri-stem,cs-uri-query,cs-version,sc-status,
        sc-bytes,cs-referer,cs-user-agent,http.request.time,url.original,url.query_decoded,c-ip,
        source.ip,source.address}'::text[] <> '{}' THEN
    SELECT array_agg(f.key || '=' || f.value) INTO named FROM jsonb_each_text(fields) AS f
     WHERE length(f.value) <= 45 AND f.value !~ '[[:alpha:]]|[0-9]{4}'
       AND octet_length(f.key) <= 200;
  END IF;
  IF said !~ '[^ -~]' THEN
    -- Only ASCII: the words are what is left between its marks. The parser would take twice as
    -- long to say the same, but for 1e5abc, which it parts after the number.
    said := replace(replace(replace(replace(replace(replace(replace(replace(replace(
            replace(replace(replace(replace(replace(replace(replace(replace(replace(said,
              '"', ' '), '''', ' '), '(', ' '), ')', ' '), '[', ' '), ']', ' '), '{', ' '),
              '}', ' '), ',', ' '), ';', ' '), '>', ' '), '|', ' '), '\', ' '), '!', ' '),
              '*', ' '), '$', ' '), '^', ' '), '`', ' ');
    RETURN array_to_tsvector(array_remove(string_to_array(lower(said), ' '), '') || named);
  END IF;
  RETURN to_tsvector('pg_catalog.simple', said) || coalesce(array_to_tsvector(named), '');
END
$$;

CREATE INDEX events_source_ts_idx     ON events (source, ts DESC);
CREATE INDEX events_host_lower_ts_idx ON events (lower(host), ts DESC);
CREATE INDEX events_action_ts_idx     ON events (action, ts DESC);
