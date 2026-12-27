# Accounts

Who enters, with what and what they did. [The rest of the API](README.md).

### `POST /api/auth/login`

Sign in. The answer sets two cookies: the session, and the one of `X-CSRF-Token`.

For anybody, without signing in.

Body: [LoginBody](#loginbody).

Answers `200`: [SessionInfo](#sessioninfo).

### `POST /api/auth/login/passkey/challenge`

What a passkey has to sign, once and in five minutes.

For anybody, without signing in.

Answers `200`: [PasskeyChallenge](#passkeychallenge).

### `POST /api/auth/login/passkey`

Sign in with what a passkey signed, with no password nor code.

For anybody, without signing in.

Body: [PasskeyLoginBody](#passkeyloginbody).

Answers `200`: [SessionInfo](#sessioninfo).

### `GET /api/auth/login/provider`

A page that sends the browser to the provider of the organization.

For anybody, without signing in.

| In the query | What it is | |
| --- | --- | --- |
| `next` (optional) | text |  |

Answers `303`, with nothing in it.

### `GET /api/auth/login/provider/return`

Where the provider sends the browser back, signed in or with the reason why not.

For anybody, without signing in.

| In the query | What it is | |
| --- | --- | --- |
| `state` (optional) | text |  |
| `code` (optional) | text |  |
| `error` (optional) | text |  |

Answers `303`, with nothing in it.

### `POST /api/auth/login/provider/code`

The code of whoever came back from the provider and has the second factor.

For anybody, without signing in.

Body: [ProviderCodeBody](#providercodebody).

Answers `200`: [SessionInfo](#sessioninfo).

### `GET /api/auth/me`

Who is signed in.

For whoever is signed in.

Answers `200`: [SessionInfo](#sessioninfo).

### `POST /api/auth/logout`

Sign out.

For whoever is signed in.

Answers `204`, with nothing in it.

### `POST /api/auth/password`

Another password for one’s own account.

For whoever is signed in.

Body: [PasswordBody](#passwordbody).

Answers `200`: [SessionInfo](#sessioninfo).

### `POST /api/auth/second-factor/draft`

A secret for an authenticator app; it keeps nothing yet.

For whoever is signed in.

Body: [ConfirmBody](#confirmbody).

Answers `200`: [SecondFactorDraft](#secondfactordraft).

### `POST /api/auth/second-factor`

Turn the second factor on.

For whoever is signed in.

Body: [SecondFactorOnBody](#secondfactoronbody).

Answers `200`: [RecoveryCodes](#recoverycodes).

### `POST /api/auth/second-factor/off`

Turn the second factor off.

For whoever is signed in.

Body: [SecondFactorOffBody](#secondfactoroffbody).

Answers `204`, with nothing in it.

### `POST /api/auth/recovery-codes`

Other recovery codes, in the place of those of before.

For whoever is signed in.

Body: [ConfirmBody](#confirmbody).

Answers `200`: [RecoveryCodes](#recoverycodes).

### `GET /api/auth/passkeys`

One’s own passkeys.

For whoever is signed in.

Answers `200`: [PasskeyList](#passkeylist).

### `POST /api/auth/passkeys`

Keep the passkey that the browser made.

For whoever is signed in.

Body: [PasskeyCreateBody](#passkeycreatebody).

Answers `201`: [Passkey](#passkey).

### `POST /api/auth/passkeys/draft`

What the browser needs to make a passkey; it keeps nothing yet.

For whoever is signed in.

Body: [PasskeyDraftBody](#passkeydraftbody).

Answers `200`: [PasskeyDraft](#passkeydraft).

### `DELETE /api/auth/passkeys/{id}`

Remove one of one’s own passkeys.

For whoever is signed in.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `GET /api/auth/provider`

With which account of the provider one’s own opens.

For whoever is signed in.

Answers `200`: [OwnProvider](#ownprovider).

### `DELETE /api/auth/provider`

Disconnect one’s own account from the provider.

For whoever is signed in.

Answers `204`, with nothing in it.

### `POST /api/auth/provider/link`

Where the browser goes to connect one’s own account with the provider.

For whoever is signed in.

Body: [ProviderLinkBody](#providerlinkbody).

Answers `200`: [ProviderLink](#providerlink).

### `GET /api/auth/sessions`

Where one’s own account is signed in.

For whoever is signed in.

Answers `200`: [OwnSessionList](#ownsessionlist).

### `POST /api/auth/sessions/{id}/end`

End one of those sessions.

For whoever is signed in.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `204`, with nothing in it.

### `POST /api/auth/sessions/end-others`

End all of them but the one that asks.

For whoever is signed in.

Answers `200`: [SessionsEnded](#sessionsended).

### `GET /api/auth/keys`

The keys of one’s own programs, without their secret.

For whoever is signed in.

Answers `200`: [ApiKeyList](#apikeylist).

### `POST /api/auth/keys`

A new key; its secret is in this answer only.

For whoever is signed in.

Body: [ApiKeyCreateBody](#apikeycreatebody).

Answers `201`: [ApiKeyCreated](#apikeycreated).

### `POST /api/auth/keys/{id}/revoke`

End one of one’s own keys.

For whoever is signed in.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [ApiKey](#apikey).

### `GET /api/auth/setup`

What the sign-in page has to know: whether there is no administrator yet, whether somebody has a passkey, and the name of the provider.

For anybody, without signing in.

Answers `200`: [SetupState](#setupstate).

### `POST /api/auth/setup`

Create the first administrator, with the code of the installation.

For anybody, without signing in.

Body: [SetupBody](#setupbody).

Answers `201`: [SessionInfo](#sessioninfo).

### `GET /api/accounts`

The accounts.

For administrators.

Answers `200`: [AccountList](#accountlist).

### `POST /api/accounts`

A new account, with a password for the first time.

For administrators.

Body: [AccountCreateBody](#accountcreatebody).

Answers `201`: [AccountWithPassword](#accountwithpassword).

### `PATCH /api/accounts/{id}`

Another name or role, or turn it on or off.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Body: [AccountUpdateBody](#accountupdatebody).

Answers `200`: [Account](#account).

### `POST /api/accounts/{id}/password`

Another password for the first time, for whoever forgot theirs.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [AccountWithPassword](#accountwithpassword).

### `POST /api/accounts/{id}/second-factor/off`

For whoever lost the phone and the codes.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [Account](#account).

### `GET /api/keys`

The keys of everybody’s programs, without their secret.

For administrators.

Answers `200`: [ApiKeyList](#apikeylist).

### `POST /api/keys/{id}/revoke`

End a key, whoever made it.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [ApiKey](#apikey).

### `GET /api/tokens`

The tokens of the machines, without their secret.

For administrators.

Answers `200`: [IngestTokenList](#ingesttokenlist).

### `POST /api/tokens`

A new token; its secret is in this answer only.

For administrators.

Body: [IngestTokenCreateBody](#ingesttokencreatebody).

Answers `201`: [IngestTokenCreated](#ingesttokencreated).

### `POST /api/tokens/{id}/revoke`

Revoke a token.

For administrators.

| In the path | What it is | |
| --- | --- | --- |
| `id` | UUID |  |

Answers `200`: [IngestToken](what-is-connected.md#ingesttoken).

### `GET /api/audit`

What everybody did, the last first.

For administrators.

| In the query | What it is | |
| --- | --- | --- |
| `action` (optional) | text | Any of these, with commas between them: `auth.login`, `auth.login_failed`, `auth.lockout`, `auth.logout`, `auth.password`, `auth.second_factor_on`, `auth.second_factor_off`, `auth.recovery_codes`, `auth.passkey_add`, `auth.passkey_remove`, `auth.provider_link`, `auth.provider_unlink`, `auth.sessions_end`, `account.create`, `account.update`, `account.password`, `account.second_factor_off`, `case.open`, `case.update`, `case.comment`, `case.close`, `case.reopen`, `case.evidence`, `case.summary`, `case.task`, `action.create`, `action.update`, `action.delete`, `action.test`, `action.ask`, `action.approve`, `action.reject`, `action.run`, `alert.triage`, `alert.bulk_triage`, `rule.update`, `rule.create`, `rule.edit`, `rule.delete`, `token.create`, `token.revoke`, `key.create`, `key.revoke`, `ingest.upload`, `host.create`, `host.update`, `host.delete`, `host.retire`, `device.create`, `device.update`, `device.delete`, `connector.create`, `connector.update`, `connector.delete`, `destination.create`, `destination.update`, `destination.delete`, `destination.test`, `events.expire`, `events.export`, `events.restore`, `events.release`, `search.save`, `search.delete`, `hunt.start`, `hunt.stop`, `exception.create`, `exception.update`, `exception.end`, `entity.update`, `entity.import`, `indicators.create`, `indicators.update`, `indicators.import`, `indicators.delete`, `audit.accept`, `secret.change`. |
| `cursor` (optional) | text (256 characters at most) | Where the answer before ended, its `nextCursor`; without it, the first ones. |
| `limit` (optional) | number from 1 to 200 | The most that one answer has. |

Answers `200`: [AuditPage](#auditpage).

### `GET /api/audit/check`

Whether it and the history of the cases are as they were written.

For administrators.

Answers `200`: [RecordCheck](#recordcheck).

### `POST /api/audit/check`

Look at all of it again now.

For administrators.

Answers `200`: [RecordCheck](#recordcheck).

### `POST /api/audit/accept`

Take note of what was found, and say why it is so.

For administrators.

Body: [RecordAcceptBody](#recordacceptbody).

Answers `200`: [RecordCheck](#recordcheck).

## What is sent and answered

### Account

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `username` | text |  |
| `name` | text |  |
| `role` | `viewer`, `analyst` or `admin` |  |
| `origin` | `configuration` or `dashboard` | Where an account comes from: ADMIN_USERNAME and ADMIN_PASSWORD_HASH, or the dashboard. |
| `secondFactor` | `true` or `false` |  |
| `temporaryUntil` | time or `null` | Until when its temporary password works; null once the person chose their own. |
| `createdAt` | time |  |
| `createdBy` | text or `null` |  |
| `lastSignInAt` | time or `null` |  |
| `disabledAt` | time or `null` | An account is never deleted, since the audit log names it: it is disabled. |

### AccountCreateBody

| Field | What it is | |
| --- | --- | --- |
| `username` | text (64 characters at most) | The name somebody signs in with. Two that differ only in capitals are the same. |
| `name` | text (100 characters at most) | Printable text only: the name is shown to others and written to the audit log. `""` when it is not said. |
| `role` | `viewer`, `analyst` or `admin` |  |

### AccountList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Account](#account) |  |

### AccountUpdateBody

| Field | What it is | |
| --- | --- | --- |
| `name` (optional) | text (100 characters at most) | Printable text only: the name is shown to others and written to the audit log. |
| `role` (optional) | `viewer`, `analyst` or `admin` |  |
| `disabled` (optional) | `true` or `false` |  |

### AccountWithPassword

An account with the password to give to its owner, which is shown once.

| Field | What it is | |
| --- | --- | --- |
| `account` | [Account](#account) |  |
| `temporaryPassword` | text |  |

### ApiKey

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text | What it is for, as whoever made it wrote it. The audit log says it with each change. |
| `prefix` | text | How it begins, to know which one it is. |
| `username` | text | In whose name it asks. |
| `role` | `viewer` or `analyst` | The most that it can do. It never does more than its account can. |
| `createdAt` | time |  |
| `expiresAt` | time |  |
| `lastUsedAt` | time or `null` |  |
| `ended` | `revoked`, `expired`, `password`, `disabled` or `null` | Null while it works. |

### ApiKeyCreateBody

`POST /api/auth/keys`: a browser that somebody left open is not enough to make one.

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) |  |
| `code` (optional) | text (40 characters at most) | Of the second factor, for the accounts that have it on. |
| `name` | text (60 characters at most) |  |
| `role` | `viewer` or `analyst` |  |
| `days` | `30`, `90`, `180` or `365` |  |

### ApiKeyCreated

A key that was just made, with its secret, which is shown once.

| Field | What it is | |
| --- | --- | --- |
| `key` | [ApiKey](#apikey) |  |
| `secret` | text |  |

### ApiKeyList

Those that work, and those that ended in the last days, the newest first.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [ApiKey](#apikey) |  |

### AuditEntry

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `at` | time |  |
| `actor` | text or `null` | Signed-in analyst, or the attempted user name for a failed login (attacker-chosen). |
| `action` | text (100 characters at most) | The action of a stored entry: one of `AUDIT_ACTIONS`, or a name this version does not know. Entries are never rewritten, so after a rollback the log holds actions a newer version wrote; they must not stop the log from being read. Writing an entry and filtering the log still take only known actions (`auditActionSchema`). |
| `target` | text or `null` | Alert, rule or token id the action applies to. |
| `ip` | text or `null` |  |
| `details` | any JSON by name |  |

### AuditPage

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [AuditEntry](#auditentry) |  |
| `nextCursor` | text (256 characters at most) or `null` |  |

### ConfirmBody

`POST /api/auth/second-factor/draft` and `POST /api/auth/recovery-codes`: the password again, and a code for an account that has the second factor on.

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) |  |
| `code` (optional) | text (40 characters at most) | Of the second factor, for the accounts that have it on. |

### IngestTokenCreateBody

| Field | What it is | |
| --- | --- | --- |
| `label` | text (100 characters at most) |  |
| `sources` | list of `linux_auth`, `nginx_access`, `apache_access`, `caddy_access`, `traefik_access`, `sysmon`, `windows_event`, `syslog`, `fortigate`, `mikrotik`, `sysmon_linux`, `journald` or `m365_audit` (13 at most) | Leave empty to allow every source. `[]` when it is not said. |
| `hosts` | list of text (256 characters at most) (100 at most) | Leave empty to allow every host. `[]` when it is not said. |

### IngestTokenCreated

| Field | What it is | |
| --- | --- | --- |
| `token` | [IngestToken](what-is-connected.md#ingesttoken) | A stored ingest token. The secret itself is shown once, when the token is created. |
| `secret` | text | The bearer token for `POST /api/ingest`; it cannot be shown again. |

### IngestTokenList

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [IngestToken](what-is-connected.md#ingesttoken) |  |

### LoginBody

| Field | What it is | |
| --- | --- | --- |
| `username` | text (128 characters at most) |  |
| `password` | text (1,024 characters at most) |  |
| `code` (optional) | text (40 characters at most) | Of the second factor, for an account that has it. |

### OwnProvider

`GET /api/auth/provider`: null where there is none in the configuration.

| Field | What it is | |
| --- | --- | --- |
| `provider` | object or `null` |  |

### OwnSession

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `current` | `true` or `false` | The one that asks. |
| `signedInWith` | `password`, `passkey` or `provider` |  |
| `ip` | text or `null` |  |
| `userAgent` | text or `null` | What the browser says that it is; anybody can write anything there. |
| `createdAt` | time |  |
| `lastSeenAt` | time |  |
| `expiresAt` | time |  |

### OwnSessionList

Those that are good now: the one that asks first, and then the last one that did something.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [OwnSession](#ownsession) |  |

### Passkey

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `name` | text | As whoever made it called it: the phone, or the laptop of the office. |
| `origin` | text | The address of the dashboard where it works, and nowhere else. |
| `synced` | `true` or `false` | Whether it is in every device of its owner, and not only in the one where it was made. |
| `createdAt` | time |  |
| `lastUsedAt` | time or `null` |  |

### PasskeyChallenge

`POST /api/auth/login/passkey/challenge`.

| Field | What it is | |
| --- | --- | --- |
| `challenge` | text |  |

### PasskeyCreateBody

What the browser answers about the one that it made: `POST /api/auth/passkeys`.

| Field | What it is | |
| --- | --- | --- |
| `name` | text (60 characters at most) |  |
| `credentialId` | text (1,364 characters at most) |  |
| `clientData` | text (4,096 characters at most) |  |
| `authenticatorData` | text (8,192 characters at most) |  |
| `publicKey` | text (4,096 characters at most) | The public half, as SPKI: `getPublicKey()` of the browser. |
| `algorithm` | `-7`, `-8` or `-257` |  |

### PasskeyDraft

What the browser needs to make one.

| Field | What it is | |
| --- | --- | --- |
| `challenge` | text |  |
| `user` | object |  |
| `user.id` | text |  |
| `user.name` | text |  |
| `user.displayName` | text |  |
| `exclude` | list of text | Those that the account has here already, so that no device makes a second one. |

### PasskeyDraftBody

`POST /api/auth/passkeys/draft`: a browser that somebody left open is not enough.

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) |  |
| `code` (optional) | text (40 characters at most) | Of the second factor, for the accounts that have it on. |

### PasskeyList

`GET /api/auth/passkeys`: those of one's own account, the newest first.

| Field | What it is | |
| --- | --- | --- |
| `items` | list of [Passkey](#passkey) |  |

### PasskeyLoginBody

`POST /api/auth/login/passkey`: what the passkey signed.

| Field | What it is | |
| --- | --- | --- |
| `credentialId` | text (1,364 characters at most) |  |
| `clientData` | text (4,096 characters at most) |  |
| `authenticatorData` | text (8,192 characters at most) |  |
| `signature` | text (2,048 characters at most) |  |

### PasswordBody

`POST /api/auth/password`: what is wrong with the new one is answered as a `400`.

| Field | What it is | |
| --- | --- | --- |
| `current` | text (1,024 characters at most) |  |
| `password` | text (1,024 characters at most) |  |

### ProviderCodeBody

`POST /api/auth/login/provider/code`, for an account with the second factor.

| Field | What it is | |
| --- | --- | --- |
| `code` | text (40 characters at most) |  |

### ProviderLink

Where the browser goes to say which account it is there.

| Field | What it is | |
| --- | --- | --- |
| `url` | text |  |

### ProviderLinkBody

`POST /api/auth/provider/link`: a browser that somebody left open is not enough.

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) |  |
| `code` (optional) | text (40 characters at most) | Of the second factor, for the accounts that have it on. |

### RecordAcceptBody

`POST /api/audit/accept`: what was found is known, and why it is so.

| Field | What it is | |
| --- | --- | --- |
| `reason` | text (500 characters at most) |  |

### RecordCheck

`GET /api/audit/check`, and `POST` to look again now.

| Field | What it is | |
| --- | --- | --- |
| `at` | time or `null` | When it was looked at; null before the first time. |
| `entries` | number | Entries that are sealed. |
| `since` | time or `null` | When the first one was sealed; what was written before is as it was then. |
| `found` | list of [RecordFinding](#recordfinding) (20 at most) | What is not as Ámbar wrote it and nobody took note of, the oldest first. |
| `total` | number | How many there are, of which `found` has the first ones. |
| `otherSecret` | `true` or `false` | The first ones do not fit and all of the others do: either `SESSION_SECRET` is another one since then, or somebody changed all of them. |

### RecordEntry

An entry as it is now, which may not be what it was.

| Field | What it is | |
| --- | --- | --- |
| `at` | time or `null` | Null when what is there cannot be read as a time. |
| `by` | text or `null` |  |
| `action` | text (100 characters at most) or `null` | One of the audit log has its action; null for one of the history of a case. |
| `case` | UUID or `null` | The case, for one of its history. |

### RecordFinding

It is one of these:

It does not say what it said when it was written.

| Field | What it is | |
| --- | --- | --- |
| `what` | `changed` |  |
| `entry` | [RecordEntry](#recordentry) | An entry as it is now, which may not be what it was. |

The entry before it is missing with its seal, which the seal of this one was made with: nobody can say whether it is as it was written.

| Field | What it is | |
| --- | --- | --- |
| `what` | `unchecked` |  |
| `entry` | [RecordEntry](#recordentry) | An entry as it is now, which may not be what it was. |

Entries that are not there any more.

| Field | What it is | |
| --- | --- | --- |
| `what` | `missing` |  |
| `entries` | number |  |
| `at` | time or `null` | When the first of them was written, or the last one before them that is there. |

Ámbar did not write it, or did while it was not sealing.

| Field | What it is | |
| --- | --- | --- |
| `what` | `added` |  |
| `entry` | [RecordEntry](#recordentry) | An entry as it is now, which may not be what it was. |

The last entries are not there any more, or are others.

| Field | What it is | |
| --- | --- | --- |
| `what` | `cut` |  |
| `at` | time | When the last one that is known to have been there was written. |

### RecoveryCodes

Shown once: each one signs in once in the place of a code.

| Field | What it is | |
| --- | --- | --- |
| `codes` | list of text |  |

### SecondFactorDraft

What an app of codes needs, before anything is kept.

| Field | What it is | |
| --- | --- | --- |
| `secret` | text | For whoever types it: base32, in groups of four. |
| `uri` | text | For whoever points the camera at it: `otpauth://totp/…`. |
| `draft` | text | The same secret, sealed by the server, to give back with the first code. |

### SecondFactorOffBody

`POST /api/auth/second-factor/off`.

| Field | What it is | |
| --- | --- | --- |
| `password` | text (1,024 characters at most) |  |
| `code` | text (40 characters at most) | Six digits, or a recovery code of sixteen letters and digits, with spaces or dashes. |

### SecondFactorOnBody

`POST /api/auth/second-factor`: turns it on.

| Field | What it is | |
| --- | --- | --- |
| `draft` | text (1,024 characters at most) |  |
| `code` | text (40 characters at most) | Six digits, or a recovery code of sixteen letters and digits, with spaces or dashes. |

### SessionInfo

The signed-in analyst; answer of `POST /api/auth/login` and `GET /api/auth/me`.

| Field | What it is | |
| --- | --- | --- |
| `id` | UUID |  |
| `username` | text |  |
| `name` | text | The name of the person; empty when nobody wrote it. |
| `role` | `viewer`, `analyst` or `admin` |  |
| `origin` | `configuration` or `dashboard` | Where an account comes from: ADMIN_USERNAME and ADMIN_PASSWORD_HASH, or the dashboard. |
| `secondFactor` | `true` or `false` | Whether it signs in with a code besides the password, whether the configuration asks for it, and how many recovery codes it has. |
| `secondFactorRequired` | `true` or `false` |  |
| `recoveryCodes` | number |  |
| `pending` | `password`, `second-factor` or `null` | What it has to do before anything else: choose a password in the place of the temporary one, or turn on the second factor where the configuration asks for it. |
| `expiresAt` | time | Absolute end of the session; idle sessions end earlier. |

### SessionsEnded

`POST /api/auth/sessions/end-others`: how many there were.

| Field | What it is | |
| --- | --- | --- |
| `ended` | number |  |

### SetupBody

| Field | What it is | |
| --- | --- | --- |
| `code` | text (200 characters at most) | The one of SETUP_CODE: whoever installed it has it, and nobody else of the network. |
| `username` | text (64 characters at most) | The name somebody signs in with. Two that differ only in capitals are the same. |
| `name` | text (100 characters at most) | Printable text only: the name is shown to others and written to the audit log. `""` when it is not said. |
| `password` | text (1,024 characters at most) | What is wrong with it is answered as a `400`, as in `POST /api/auth/password`. |

### SetupState

What the sign-in page has to know before anybody signs in: whether nobody can enter yet, so the first administrator has to be created, whether somebody has a passkey, and the name of the provider of the organization, or null.

| Field | What it is | |
| --- | --- | --- |
| `needed` | `true` or `false` |  |
| `passkeys` | `true` or `false` |  |
| `provider` | text or `null` |  |
