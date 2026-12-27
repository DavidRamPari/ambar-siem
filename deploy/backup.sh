#!/usr/bin/env bash
# Takes a copy of all that Ámbar knows, brings it back in a database of its own to see that it is
# good, and says how it went (docs/INSTALL.md, "Copies"). It runs in the container `backup`, with
# the programs of the image of PostgreSQL.
#
#   backup.sh daily            a copy each day at BACKUP_TIME, without end
#   backup.sh now              one now
#   backup.sh last             the last one that was good, how many hours ago, and what is wrong
#                              with the one that was tried after it, if there is one
#   backup.sh restore <copy>   puts a copy in the place of what the database has
#
# In the folder:
#
#   copies/20261225T080000Z/   one for each copy
#     database.dump            all but the events
#     settings.tar             deploy/.env and the certificates that somebody gave
#     certificates.tar         the authority and the certificates of the proxy
#     counts.tsv               how many rows each table has
#     sizes.tsv                what each table takes in the disk of the database
#     migration                the last change of the database that this version of Ámbar has
#     files.sha256             of all of these, and of the events that go with them
#   events/events_20261224.<what it has>.dump
#
# A day of events that did not change since the last copy is not written again: the copies share
# its file. So each night costs one day, whatever the history has. events/untried has the days that
# were never brought back, because there was no room to try all of them in one night.
set -euo pipefail
# It has every secret of the installation.
umask 077

FOLDER=${BACKUP_FOLDER:-/backup}
# For the database in which a copy is tried. It takes what that copy does, for some minutes.
TRIAL=${BACKUP_TRIAL:-/trial}
SETTINGS=${BACKUP_SETTINGS:-/ambar}
PROXY=${BACKUP_PROXY:-/proxy}
KEEP_DAYS=${BACKUP_KEEP_DAYS:-14}
# What the server never uses for events (packages/server/src/health/room.ts).
RESERVE_GB=${DISK_RESERVE_GB:-1}
TIME=${BACKUP_TIME:-03:00}
DATABASE=${PGDATABASE:-ambar}
export PGDATABASE=$DATABASE
# "eventday" in ASCII.
DAYS_LOCK=$((16#6576656e74646179))

log() { printf '%s %s\n' "$(date +%Y-%m-%dT%H:%M:%S%z)" "$*" >&2; }

# What can go wrong, as the page Health calls it. Each step is a process of its own, which ends
# with the number of what it was: Bash does not stop at an error inside of what somebody waits for.
PROBLEMS=(folder moved dump damaged trial)
# die <problem> "what happened"
die() {
  local i
  log "${*:2}"
  for i in "${!PROBLEMS[@]}"; do [ "${PROBLEMS[i]}" != "$1" ] || exit $((10 + i)); done
  exit 1
}
# problem_of <status> <what the step does when it says nothing else>
problem_of() {
  if [ "$1" -ge 10 ] && [ "$1" -lt $((10 + ${#PROBLEMS[@]})) ]; then printf '%s' "${PROBLEMS[$1 - 10]}"; else printf '%s' "$2"; fi
}

# sql "query" [psql options]: one value for each line, tabs between the columns.
sql() { psql --no-psqlrc --quiet --no-align --tuples-only --field-separator=$'\t' --set ON_ERROR_STOP=1 "${@:2}" <<<"$1"; }

# ---- what there is in a database --------------------------------------------------------------

# The tables with events, one for each day and one for those whose day has none.
EVENT_TABLES="SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
  WHERE i.inhparent = 'public.events'::regclass ORDER BY c.relname"

# Every table with its rows. The ones that Ámbar is filling before it uses them are not data yet.
COUNTS="SELECT format('SELECT %L, count(*) FROM public.%I;', c.relname, c.relname) FROM pg_class c
  WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname !~ '^loading_'
  ORDER BY c.relname \\gexec"
# What each of them takes, with its indexes.
SIZES="SELECT c.relname, pg_total_relation_size(c.oid) FROM pg_class c
  WHERE c.relnamespace = 'public'::regnamespace AND c.relkind = 'r' AND c.relname !~ '^loading_'
  ORDER BY c.relname"

# in_snapshot "queries": what the database had when the copy began, whatever arrives meanwhile.
in_snapshot() {
  sql "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;
SET TRANSACTION SNAPSHOT '$SNAPSHOT';
$1
;
COMMIT;"
}

# ---- to take a copy -----------------------------------------------------------------------------

# take <name>
take() {
  local partial=$FOLDER/copies/.partial migration table key count file
  is_the_folder
  mkdir -p "$FOLDER/copies" "$FOLDER/events" 2>/dev/null || die folder "cannot write in the folder of the copies"
  rm -rf "$partial" "$FOLDER"/events/.partial 2>/dev/null || true
  mkdir "$partial" 2>/dev/null || die folder "cannot write in the folder of the copies"
  explain

  # A session that only holds the snapshot. Each program that reads ends its own, so no table is
  # held for longer than it takes to read it. It also has the lock with which the server changes the
  # days (EVENT_DAYS_LOCK in db/event-days.ts), so none leaves in the middle: it tries again later.
  coproc HOLD { psql --no-psqlrc --quiet --no-align --tuples-only 2>&1; }
  # shellcheck disable=SC2153 # HOLD_PID is of the line above.
  local hold=$HOLD_PID answer=${HOLD[0]} ask=${HOLD[1]}
  printf '%s\n' "SELECT 'held' FROM (SELECT pg_advisory_lock_shared(hashtextextended('public', $DAYS_LOCK))) AS lock;" \
    'BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;' 'SELECT pg_export_snapshot();' >&"$ask"
  read -r -t 600 -u "$answer" SNAPSHOT || SNAPSHOT=''
  [ "$SNAPSHOT" != held ] || read -r -t 60 -u "$answer" SNAPSHOT || SNAPSHOT=''
  [[ $SNAPSHOT =~ ^[0-9A-F]+-[0-9A-F]+-[0-9]+$ ]] || die dump "the database does not answer: $SNAPSHOT"

  migration=$(in_snapshot 'SELECT name FROM public.pgmigrations ORDER BY run_on DESC, id DESC LIMIT 1')
  printf '%s\n' "$migration" >"$partial/migration"
  in_snapshot "$COUNTS" >"$partial/counts.tsv"
  in_snapshot "$SIZES" >"$partial/sizes.tsv"
  pg_dump --snapshot="$SNAPSHOT" --format=custom --compress=zstd:3 --no-owner --no-privileges \
    --exclude-table='public.loading_*' --exclude-table-data='public.events_*' \
    --file="$partial/database.dump" || not_dumped "pg_dump failed"

  : >"$partial/events"
  while read -r table; do
    # The number of a transaction only grows. With as many rows as before, the sum of the ones that
    # wrote them is the same only if no row is another one.
    IFS=$'\t' read -r count key < <(in_snapshot \
      "SELECT count(*), coalesce(sum(xmin::text::bigint), 0) FROM public.$table")
    [ "$count" != 0 ] || continue
    key=$(printf '%s %s %s %s' "$table" "$count" "$key" "$migration" | sha256sum)
    file=$table.${key:0:16}.dump
    if [ ! -f "$FOLDER/events/$file" ]; then
      pg_dump --snapshot="$SNAPSHOT" --format=custom --compress=zstd:3 --data-only \
        --table="public.$table" --file="$FOLDER/events/.partial" || not_dumped "pg_dump failed with $table"
      mv "$FOLDER/events/.partial" "$FOLDER/events/$file"
      printf '%s\n' "$file" >>"$partial/.new"
    fi
    printf '%s\n' "$file" >>"$partial/events"
  done < <(in_snapshot "$EVENT_TABLES")
  printf 'COMMIT;\n' >&"$ask"
  eval "exec $ask>&-"
  wait "$hold" 2>/dev/null || true

  # What is not in the database. Without the settings, what is encrypted in it cannot be read.
  if [ -f "$SETTINGS/.env" ]; then
    (cd "$SETTINGS" && find .env authority certificate -type f 2>/dev/null || true) |
      tar --create --file="$partial/settings.tar" --directory="$SETTINGS" --files-from=- || die folder "cannot copy the settings"
  fi
  if [ -d "$PROXY/caddy" ]; then
    tar --create --file="$partial/certificates.tar" --directory="$PROXY" caddy || die folder "cannot copy the certificates"
  fi

  sums "$partial" >"$partial/files.sha256" || die folder "cannot read what was written"
  share_again "$partial"
  # All that it has, and then its name: after a power cut there is a whole copy or none.
  on_disk
  mv "$partial" "$FOLDER/copies/$1" || die folder "cannot write in the folder of the copies"
  on_disk
}

# What was written in the folder is on its disk, and not only in the memory of the machine. With
# the name of a folder alone, `sync` keeps the names that are in it and nothing of what they have.
on_disk() { sync --file-system "$FOLDER" 2>/dev/null || sync; }

# What pg_dump could not do may be to write.
not_dumped() {
  has_room || die folder "there is no room in the folder of the copies"
  die dump "$1"
}

# Whether a megabyte still fits in the folder of the copies.
has_room() {
  local fits=0
  dd if=/dev/zero of="$FOLDER/.room" bs=1M count=1 2>/dev/null || fits=1
  rm -f "$FOLDER/.room"
  return "$fits"
}

# A day whose file was damaged was written again, and has the same for the copies that had it. A
# file of pg_dump says when it was made, so its SHA-256 is another one.
share_again() {
  local file line other
  while read -r file; do
    line=$(grep -F "  ../../events/$file" "$1/files.sha256")
    for other in "$FOLDER"/copies/2*/files.sha256; do
      grep -qF "  ../../events/$file" "$other" 2>/dev/null || continue
      { grep -vF "  ../../events/$file" "$other" || true; printf '%s\n' "$line"; } >"$other.new"
      mv "$other.new" "$other"
    done
  done < <(cat "$1/.new" 2>/dev/null)
}

# The SHA-256 of what a copy has, with paths from its folder, as `sha256sum --check` takes them.
# The ones of the events that are of before are taken from the copy that had them.
sums() {
  local file known
  (cd "$1" && find . -maxdepth 1 -type f ! -name files.sha256 ! -name .new -printf '%P\n' | sort | xargs sha256sum)
  while read -r file; do
    known=$(cat "$FOLDER"/copies/2*/files.sha256 2>/dev/null | grep -F "  ../../events/$file" | tail -n 1) || true
    if [ -n "$known" ] && ! grep -qxF "$file" "$1/.new" 2>/dev/null; then
      printf '%s\n' "$known"
    else
      (cd "$FOLDER/copies" && sha256sum "../events/$file" | sed 's#  \.\./events/#  ../../events/#')
    fi
  done <"$1/events"
}

# ---- to bring one back -----------------------------------------------------------------------------

# bring <copy> <files of events>: into the database of PGHOST, which has nothing, and then every
# table has to have what it had. The tables go first, then the rows, and the indexes at the end: it
# is several times as fast.
bring() {
  local copy=$1 file
  pg_restore --exit-on-error --no-owner --dbname="$DATABASE" --section=pre-data --section=data "$copy/database.dump"
  while read -r file; do
    pg_restore --exit-on-error --no-owner --dbname="$DATABASE" --data-only "$FOLDER/events/$file"
  done <"$2"
  pg_restore --exit-on-error --no-owner --dbname="$DATABASE" --section=post-data --jobs=2 "$copy/database.dump"
  local brought
  brought=$(sed 's/\..*//' "$2")
  sql "$COUNTS" >"$2.counts"
  diff <(sort "$copy/counts.tsv" | without_other_days "$brought") \
    <(sort "$2.counts" | without_other_days "$brought") >&2 || die trial "it does not have the same as the copy"
}
# The days that were not brought are empty, and that is right.
without_other_days() {
  awk -F'\t' -v days="$1" 'BEGIN { split(days, list, "\n"); for (i in list) brought[list[i]] = 1 }
    $1 !~ /^events_([0-9]+|other)$/ || $1 in brought'
}

as_postgres() { if [ "$(id -u)" = 0 ]; then setpriv --reuid=postgres --regid=postgres --init-groups "$@"; else "$@"; fi; }

# try <copy>: each file is as it was written, and the copy comes back in a database that is made
# for that and goes away. With it come the days of events that this copy wrote, and one of the
# others, another each night. The same steps bring back a copy when it is needed.
#
# After a version that changes the database every day is written again, and all of them would come
# back in one night, in the disk that the database is filling. So as many as there is room for are
# tried, and the rest wait for the nights after.
try() {
  local copy=$FOLDER/copies/$1 others status=0 waiting=0
  whole "$copy" || {
    # The next copy writes that day again, if the database still has it.
    while read -r others; do mv "$FOLDER/$others" "$FOLDER/$others.damaged" 2>/dev/null || true; done \
      < <(cd "$copy" && sha256sum --check --quiet files.sha256 2>/dev/null | sed -n 's#^\.\./\.\./\(events/.*\): FAILED.*#\1#p')
    die damaged "a file of the copies is not as it was written. Is their disk failing?"
  }

  stop_trial
  # PostgreSQL does not run as root, and its user has to get to its folder.
  { mkdir -p "$TRIAL" && chmod 711 "$TRIAL" && mkdir "$TRIAL/work"; } || die trial "cannot write in $TRIAL"
  # The ones of this night and those that wait since another one, the newest first, and then one of
  # the others.
  cat "$copy/.new" "$FOLDER/events/untried" 2>/dev/null | sort -ru | grep -xF -f "$copy/events" >"$TRIAL/work/asked" || true
  cp "$TRIAL/work/asked" "$FOLDER/events/untried" 2>/dev/null || die folder "cannot write in the folder of the copies"
  others=$(grep -vxF -f "$TRIAL/work/asked" "$copy/events" || true)
  { cat "$TRIAL/work/asked" && { [ -z "$others" ] || other <<<"$others"; }; } |
    that_fit "$copy" >"$TRIAL/work/days" || die trial "there is no room to bring the copy back in the disk of the database"
  grep -vxF -f "$TRIAL/work/days" "$TRIAL/work/asked" >"$TRIAL/work/waiting" || true
  waiting=$(wc -l <"$TRIAL/work/waiting")
  [ "$waiting" = 0 ] || log "days of events that wait for another night, because there is no room for all: $waiting"
  # From here on, the database of Ámbar is another one.
  export PGHOST=$TRIAL/work/socket PGPORT=5432 PGUSER=trial
  unset PGPASSWORD
  [ "$(id -u)" != 0 ] || chown postgres:postgres "$TRIAL/work"
  as_postgres mkdir "$PGHOST"
  as_postgres initdb --pgdata="$TRIAL/work/data" --username=trial --auth=trust --encoding=UTF8 --locale=C --no-sync >/dev/null
  # It is thrown away, so it does not wait for the disk and keeps little to go back to (TRIAL_WAL).
  as_postgres pg_ctl --pgdata="$TRIAL/work/data" --log="$TRIAL/work/log" --wait --timeout=120 --silent start -o "-k $PGHOST -c listen_addresses='' \
    -c fsync=off -c full_page_writes=off -c max_locks_per_transaction=512 -c wal_level=minimal -c max_wal_senders=0 -c max_wal_size=${TRIAL_WAL}MB"
  createdb "$DATABASE"
  bash "$0" bring "$copy" "$TRIAL/work/days" || status=$?
  [ "$status" = 0 ] || tail -n 5 "$TRIAL/work/log" >&2 2>/dev/null || true
  wc -l <"$TRIAL/work/days"
  [ "$status" != 0 ] || cp "$TRIAL/work/waiting" "$FOLDER/events/untried" || true
  stop_trial
  [ "$status" = 0 ] || die trial "the copy could not be brought back"
}
# Megabytes that the database of the trial writes before it forgets what it wrote.
TRIAL_WAL=512
# that_fit <copy>: of the days that it is given, one file in each line, those that can be brought
# back with the rest of the copy, in their order. It ends with an error when not even the rest can.
#
# The days leave free what the page Health asks of the disk (isDiskLow in health/signs.ts), so that
# no night raises an alert, or half of what there is when that is already less. The rest is always
# tried while it does not fill the disk: a copy that nobody tried is no copy.
that_fit() {
  local free='' size=''
  if [ ! -f "$1/sizes.tsv" ]; then
    cat
    return
  fi
  read -r free size < <(df --block-size=1 --output=avail,size "$TRIAL" 2>/dev/null | tail -n 1) || true
  awk -F'\t' -v reserve="$RESERVE_GB" -v wal="$((TRIAL_WAL * 1048576))" \
    -v free="${BACKUP_TRIAL_FREE:-${free:-1e18}}" -v size="${size:-0}" '
    # What comes back while its indexes are made, what it writes down, and any new database.
    function takes(bytes) { return bytes * 1.3 + min(bytes, wal) + 64e6 }
    function min(a, b) { return a < b ? a : b }
    function max(a, b) { return a > b ? a : b }
    # Everything but the days has been counted.
    function begin() {
      begun = 1
      low = max(size * 0.05, 1e9 * max(1, 3 * reserve))
      room = max(free - low, min(free / 2, free - 1.5e9 * reserve))
      if (takes(all) > free - 2e8) exit 1
    }
    FILENAME != "-" { bytes[$1] = $2; if ($1 !~ /^events_([0-9]+|other)$/) all += $2; next }
    !begun { begin() }
    { table = $1; sub(/\..*/, "", table) }
    takes(all + bytes[table]) <= room { all += bytes[table]; print }
    END { if (!begun) begin() }
  ' "$1/sizes.tsv" -
}
whole() { (cd "$1" && sha256sum --check --quiet files.sha256) >&2; }
# other: of the days that a copy did not write, one in each line and the oldest first, the one in
# the middle. Each night the oldest leaves and another one comes in, so each day is there once
# while it is kept. Chosen by the number of the night, which moves as the days do, half of them
# never came back when there was an even number of them.
other() {
  local days
  days=$(cat)
  sed -n "$(($(wc -l <<<"$days") / 2 + 1))p" <<<"$days"
}
stop_trial() {
  if [ -f "$TRIAL/work/data/postmaster.pid" ]; then
    as_postgres pg_ctl --pgdata="$TRIAL/work/data" --mode=immediate --wait --silent stop >/dev/null 2>&1 || true
  fi
  rm -rf "$TRIAL/work"
}

# ---- one copy, from the beginning to what is said of it -----------------------------------------------

# An empty folder is what a disk leaves in its place when it is not mounted. What is written there
# is not a copy anywhere else, and nobody would know.
is_the_folder() {
  local last
  last=$(tell "SELECT name FROM backups WHERE problem IS NULL AND folder = :'folder' ORDER BY started_at DESC LIMIT 1" || true)
  [ -n "$last" ] && [ ! -d "$FOLDER/copies/$last" ] || return 0
  # With others of its copies there, it is the folder, and that one left it some other way: a
  # database that came from another machine speaks of the copies of that one, and somebody can have
  # deleted it. To stop here would be to stop for ever, with no copy at all.
  if [ -n "$(find "$FOLDER/copies" -mindepth 1 -maxdepth 1 -type d -name '2*Z' 2>/dev/null | head -n 1)" ]; then
    log "the last copy that the database knows is $last, which is not in the folder; others are, so it goes on"
    return 0
  fi
  die moved "the last copy is not in the folder: is its disk mounted?"
}

# tell "query" [psql options]: to the table where the page Health reads, which the version of
# Ámbar that is running may not have yet.
tell() {
  [ "$(sql "SELECT to_regclass('public.backups') IS NOT NULL")" = t ] || return 0
  sql "$1" --set=folder="${BACKUP_DIR:-$FOLDER}" "${@:2}"
}

# One at a time, wherever each one runs: the database keeps the turn while this session lasts. When
# it does not answer there is no copy to take, and that is what will be said.
wait_turn() {
  local answer=''
  coproc TURN { psql --no-psqlrc --quiet --no-align --tuples-only 2>&1; }
  printf "SELECT pg_try_advisory_lock(hashtext('ambar.backup'));\n" >&"${TURN[1]}"
  read -r -t 60 -u "${TURN[0]}" answer || true
  [ "$answer" != f ] || {
    log "another copy is being taken"
    exit 1
  }
}

now() {
  wait_turn
  local started name status=0 problem='' events=0 days=0 tried=0
  # The name of a copy is the second in which it began.
  sleep 1
  started=$(date -u +%Y-%m-%dT%H:%M:%SZ)
  name=$(tr -d ':-' <<<"$started")
  log "taking the copy $name"
  bash "$0" take "$name" || {
    status=$?
    problem=$(problem_of "$status" dump)
    # A step that ended without saying why may have had nowhere to write: with some kilobytes left
    # what does not fit is a line of text, and not what pg_dump writes.
    if [ "$status" -lt 10 ] && ! has_room; then
      log "there is no room in the folder of the copies"
      problem=folder
    fi
  }
  if [ "$status" = 0 ]; then
    log "bringing it back to see that it is good"
    tried=$(bash "$0" try "$name") || {
      status=$?
      problem=$(problem_of "$status" trial)
    }
  fi

  local copy=$FOLDER/copies/$name
  if [ -d "$copy" ]; then
    events=$(awk -F'\t' '$1 ~ /^events_([0-9]+|other)$/ { n += $2 } END { print n + 0 }' "$copy/counts.tsv")
    days=$(wc -l <"$copy/events")
    rm -f "$copy/.new"
  fi
  if [ "$status" = 0 ]; then
    bash "$0" forget "$name" || log "the old copies could not be taken away"
  else
    # It stays for whoever wants to look at it, with a name that nobody brings back by mistake.
    [ ! -d "$copy" ] || mv "$copy" "$copy-$problem"
    rm -rf "$FOLDER/copies/.partial" "$FOLDER/events/.partial" 2>/dev/null || true
    # Its good name does not come back with a power cut either.
    on_disk
  fi
  tell "INSERT INTO backups (name, folder, started_at, finished_at, problem, bytes, events, days, tried_days)
      VALUES (:'name', :'folder', :'started', now(), nullif(:'problem', ''), :'bytes', :'events', :'days', :'tried')" \
    --set=name="$name" --set=started="$started" --set=problem="$problem" \
    --set=bytes="$(du -sk "$FOLDER" 2>/dev/null | awk '{ print $1 * 1024 }' || echo 0)" \
    --set=events="$events" --set=days="$days" --set=tried="${tried:-0}" || log "the database was not told"
  [ "$status" = 0 ] || {
    log "the copy $name is not good: $problem"
    return 1
  }
  log "the copy $name is good: $events events in $days days, $tried of them brought back"
}

# The last copy of each day stays for KEEP_DAYS days, and those of today. The last good one never
# goes. A file of events goes when no copy has it.
#
# forget <name of the newest>
forget() {
  local copy name day kept='' limit used file newest=$1
  limit=$(date -u -d "$KEEP_DAYS days ago" +%Y%m%d)
  while read -r copy; do
    name=${copy##*/}
    day=${name:0:8}
    if [ "$name" = "$newest" ]; then
      kept=$day
    elif [[ $name == *-* ]] || [ "$day" -lt "$limit" ] || { [ "$day" = "$kept" ] && [ "$day" != "${newest:0:8}" ]; }; then
      rm -rf "$copy"
    else
      kept=$day
    fi
  done < <(find "$FOLDER/copies" -maxdepth 1 -type d -name '2*' | sort -r)
  # All of the lists have to be read before anything goes.
  used=$(sort -u "$FOLDER"/copies/2*/events)
  while read -r file; do
    grep -qxF -- "$file" <<<"$used" || rm -f "$FOLDER/events/$file"
  done < <(find "$FOLDER/events" -maxdepth 1 -type f -name '*.dump' -printf '%P\n')
  find "$FOLDER/events" -maxdepth 1 -type f -name '*.damaged' -mtime "+$KEEP_DAYS" -delete
}

last() {
  sql "SELECT name, floor(extract(epoch FROM now() - finished_at) / 3600)::int,
      (SELECT problem FROM backups ORDER BY started_at DESC LIMIT 1)
    FROM backups WHERE problem IS NULL ORDER BY started_at DESC LIMIT 1"
}

restore() {
  local copy=$FOLDER/copies/${1:?which copy}
  wait_turn
  [ -f "$copy/files.sha256" ] || die folder "there is no copy $1"
  log "looking at the files of $1"
  whole "$copy" || die damaged "a file of the copy is not as it was written"
  log "bringing it back"
  dropdb --if-exists --force --maintenance-db=postgres "$DATABASE"
  createdb --maintenance-db=postgres "$DATABASE"
  cp "$copy/events" "${TMPDIR:-/tmp}/ambar-days"
  bring "$copy" "${TMPDIR:-/tmp}/ambar-days"
  sql "ANALYZE"
  came_from "$1" || log "the database was not told which copy it came from"
  log "every table has what it had"
}

# A database does not know of the copy that it comes from, whose row was written after it was read.
# The last one that it knows is the one before, which may have left the folder since: that is what
# a disk that is not mounted looks like, and no other copy would be taken (is_the_folder).
#
# came_from <copy>
came_from() {
  local copy=$FOLDER/copies/$1 started
  # One that was not good has another name, and whoever brings it back knows that.
  [[ $1 =~ ^[0-9]{8}T[0-9]{6}Z$ ]] || return 0
  started="${1:0:4}-${1:4:2}-${1:6:2}T${1:9:2}:${1:11:2}:${1:13:2}Z"
  tell "INSERT INTO backups (name, folder, started_at, finished_at, problem, bytes, events, days, tried_days)
      VALUES (:'name', :'folder', :'started', :'started', NULL, :'bytes', :'events', :'days', :'days')
      ON CONFLICT (name) DO NOTHING" \
    --set=name="$1" --set=started="$started" \
    --set=bytes="$(du -sk "$FOLDER" 2>/dev/null | awk '{ print $1 * 1024 }' || echo 0)" \
    --set=events="$(awk -F'\t' '$1 ~ /^events_([0-9]+|other)$/ { n += $2 } END { print n + 0 }' "$copy/counts.tsv")" \
    --set=days="$(wc -l <"$copy/events")"
}

daily() {
  local at child=''
  # What is being done is left as it is, and the next one begins again.
  trap '[ -z "$child" ] || kill "$child" 2>/dev/null || true; exit 0' TERM INT
  log "a copy each day at $TIME ($(date +%Z)), in ${BACKUP_DIR:-$FOLDER}"
  # A machine that was off at that time does not wait for the next one, and a new installation has
  # its first copy at once.
  if [ -z "$(sql "SELECT 1 FROM backups WHERE problem IS NULL AND started_at > now() - interval '24 hours' LIMIT 1" 2>/dev/null || true)" ]; then
    sleep "${BACKUP_FIRST_WAIT:-60}" &
    child=$!
    wait "$child" || true
    bash "$0" now &
    child=$!
    wait "$child" || true
  fi
  while :; do
    at=$(time_of today)
    [ "$at" -gt "$(date +%s)" ] || at=$(time_of tomorrow)
    sleep "$((at - $(date +%s)))" &
    child=$!
    wait "$child" || true
    bash "$0" now &
    child=$!
    wait "$child" || true
  done
}

# time_of today|tomorrow: the moment of the copy of that day. On the night that the clocks go
# forward its hour may not be there, and `date` ends with an error: this script ended with it, and
# its container started again and again until that day was over. Counted from noon, which every
# day has, the copy of that night is an hour away from its time.
time_of() {
  date -d "$1 $TIME" +%s 2>/dev/null && return
  echo "$(($(date -d "$1 12:00" +%s) + (10#${TIME%:*} - 12) * 3600 + 10#${TIME#*:} * 60))"
}

# For whoever finds the folder some day.
explain() {
  cat >"$FOLDER/README.txt" <<'TEXT'
Copies of Ámbar (https://github.com/DavidRamPari/ambar-siem).

They have all that the database had: its events, every account and every secret of the
installation. Whoever can read this folder can read all of it. The days of events that had left
the database for the archive (EVENT_ARCHIVE_DIR) are in that other folder, and not here.

To bring the last one back, in a machine with Docker and the same version of Ámbar or a newer one:

  sudo ./deploy/ambar restore <this folder>

Without Ámbar, database.dump and the files of events/ are archives of pg_dump, for the
pg_restore of PostgreSQL 16.

----

Copias de Ámbar. Tienen todo lo que tenía la base de datos: sus eventos, las cuentas y los
secretos de la instalación. Quien puede leer esta carpeta puede leerlo todo. Los días de eventos
que habían salido de la base de datos hacia el archivo (EVENT_ARCHIVE_DIR) están en esa otra
carpeta, y no aquí. Para traer la última, en una máquina con Docker y la misma versión de Ámbar o
una más nueva:

  sudo ./deploy/ambar restore <esta carpeta>
TEXT
}

case ${1:-} in
  daily) daily ;;
  now) now ;;
  last) last ;;
  restore) restore "${2:-}" ;;
  # The steps of a copy.
  take) take "$2" ;;
  try) try "$2" ;;
  bring) bring "$2" "$3" ;;
  forget) forget "$2" ;;
  other) other ;;
  fit) that_fit "$2" ;;
  *)
    sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
    ;;
esac
