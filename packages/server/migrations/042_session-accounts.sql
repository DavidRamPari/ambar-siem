-- Migration 042: the accounts of one session leave the inventory (S82, ARCHITECTURE §8.11).
--
-- OpenSSH for Windows serves each connection as an account of its own (`sshd_4148`), and every one
-- was noted as somebody new. They took the room that a host has for its names, and what is noted
-- does not leave to make room.

-- Up Migration

-- Those that somebody spoke of stay.
DELETE FROM entities
 WHERE kind = 'user' AND stated_at IS NULL
   AND key ~ '^(sshd_[0-9]+|winrm va_[0-9]+_.+)$';

-- Down Migration

-- Nothing to undo: the version before notes again the ones that it sees.
SELECT 1;
