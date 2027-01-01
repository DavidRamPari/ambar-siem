-- Migration 042: the accounts of one session leave the inventory (S82, ARCHITECTURE §8.11).
--
-- OpenSSH for Windows serves each connection as an account of its own (`sshd_4148`), and every one
-- was noted as somebody new. They took the room that a host has for its names, and what is noted
-- does not leave to make room.

-- Up Migration

-- Those that somebody spoke of stay. So do the ones of a host that no log of Windows came from:
-- only a Windows makes them, and on a Linux `sshd_1` is an account that somebody made (S91).
DELETE FROM entities e
 WHERE e.kind = 'user' AND e.stated_at IS NULL
   AND e.key ~ '^(sshd_[0-9]+|winrm va_[0-9]+_.+)$'
   AND EXISTS (
     SELECT FROM ingest_streams s
      WHERE s.tenant_id = e.tenant_id AND lower(s.host) = e.seen_by
        AND s.source IN ('windows_event', 'sysmon')
   );

-- Down Migration

-- Nothing to undo: the version before notes again the ones that it sees.
SELECT 1;
