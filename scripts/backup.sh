#!/usr/bin/env bash
# backup.sh: compressed, checksummed backups with rotation.
#
#   backup.sh -d DEST [-k KEEP] [-n NAME] [-x PATTERN]... [-l] SOURCE...
#   backup.sh -V -d DEST [-n NAME] [-l]
#
#   -d DEST     folder the backups go in (created if missing)
#   -k KEEP     how many backups of NAME to keep (default 7)
#   -n NAME     backup name, the start of each file name (default: short host name)
#   -x PATTERN  leave out files matching PATTERN (tar --exclude), repeatable;
#               an absolute path like /root/.cache works too
#   -l          also log to syslog (tag server-backup), for cron
#   -V          verify mode: check every backup of NAME against its checksum
#
# Each run writes DEST/NAME-YYYYMMDDTHHMMSSZ.tar.gz and a .sha256 next to it, then
# deletes all but the newest KEEP backups of NAME. The archive is written under a
# temporary name and only renamed into place once it has been read back in full,
# so a failed or interrupted run never leaves a half-written backup and never
# deletes an old one.
#
# Exit codes: 0 ok, 1 failed, 2 usage error, 3 another run of NAME holds the lock.

set -euo pipefail
umask 077
export LC_ALL=C   # byte order for sorting, plain English messages
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

prog=${0##*/}
dest=""
keep=7
name=$(hostname -s)
syslog=0
verify=0
excludes=()
# Timestamp part of a backup file name, as a glob. Rotation and verify only ever
# touch files that match NAME-<stamp>.tar.gz exactly.
stamp='[0-9][0-9][0-9][0-9][0-9][0-9][0-9][0-9]T[0-9][0-9][0-9][0-9][0-9][0-9]Z'

log() {
  printf '%s %s: %s\n' "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$prog" "$*" >&2
  if ((syslog)); then logger -t server-backup -- "$*" || true; fi
}
die() { log "ERROR: $*"; exit 1; }
usage() {
  sed -n '4,5p' "$0" | sed 's/^# *//' >&2
  exit 2
}
# Any command that fails under set -e still leaves a line in syslog.
trap 'log "ERROR: command failed at line $LINENO"' ERR

while getopts ':d:k:n:x:lVh' opt; do
  case $opt in
    d) dest=$OPTARG ;;
    k) keep=$OPTARG ;;
    n) name=$OPTARG ;;
    x) excludes+=("${OPTARG#/}") ;;  # archive names have no leading /, so /a/b means a/b
    l) syslog=1 ;;
    V) verify=1 ;;
    *) usage ;;
  esac
done
shift $((OPTIND - 1))

[[ -n $dest ]] || usage
[[ $keep =~ ^[1-9][0-9]*$ ]] || { log "KEEP must be a whole number of at least 1"; usage; }
[[ $name =~ ^[A-Za-z0-9._-]+$ ]] || { log "NAME may only use letters, digits, . _ -"; usage; }

backups_of_name() {  # oldest first: the timestamp sorts as text
  shopt -s nullglob
  # shellcheck disable=SC2206  # $stamp is meant to expand as a glob
  backups=("$dest/$name"-$stamp.tar.gz)
  shopt -u nullglob
}

if ((verify)); then
  [[ $# -eq 0 ]] || usage
  [[ -d $dest ]] || die "no such folder: $dest"
  backups_of_name
  ((${#backups[@]} > 0)) || die "no backups of $name in $dest"
  bad=0
  for f in "${backups[@]}"; do
    if [[ ! -f $f.sha256 ]]; then
      log "MISSING checksum: ${f##*/}"; bad=$((bad + 1))
    elif (cd "$dest" && sha256sum --status -c -- "${f##*/}.sha256"); then
      log "OK ${f##*/}"
    else
      log "BAD ${f##*/} (does not match its checksum)"; bad=$((bad + 1))
    fi
  done
  ((bad == 0)) || die "$bad of ${#backups[@]} backups failed verification"
  log "all ${#backups[@]} backups of $name verified"
  exit 0
fi

[[ $# -gt 0 ]] || usage

mkdir -p -- "$dest"
dest=$(realpath -- "$dest")

# One run per NAME at a time: a slow run must not overlap with the next cron run.
exec 9>"$dest/.$name.lock"
if ! flock -n 9; then
  log "another backup of $name is still running, skipping this one"
  exit 3
fi

# Archive paths relative to / (no leading slash), so a restore goes wherever -C points.
paths=()
for src in "$@"; do
  [[ -e $src ]] || die "source not found: $src"
  abs=$(realpath -- "$src")
  [[ $abs != / ]] || die "refusing to back up / as a whole; list the folders instead"
  paths+=("${abs#/}")
done
# Never back up the backups (when DEST is inside a source).
excludes+=("${dest#/}")

ts=$(date -u +%Y%m%dT%H%M%SZ)
final="$dest/$name-$ts.tar.gz"
[[ ! -e $final ]] || die "already exists: $final"
tmp="$final.part"
trap 'rm -f -- "$tmp" "$tmp.sha256"' EXIT

log "backing up ${*} to ${final##*/}"
tar_args=(--create --gzip --file "$tmp" --directory /)
for x in "${excludes[@]}"; do tar_args+=(--exclude "$x"); done

rc=0
tar "${tar_args[@]}" -- "${paths[@]}" || rc=$?
# GNU tar: 1 = some files changed while being read (normal on a live server,
# e.g. logs); 2 = real error (unreadable file, disk full, ...).
if ((rc == 1)); then
  log "WARNING: some files changed while being read; their copies may be inconsistent"
elif ((rc != 0)); then
  die "tar failed (exit $rc), no backup written"
fi

# Read the whole archive back: catches truncation and gzip corruption.
entries=$(tar --list --gzip --file "$tmp" | wc -l) || die "new archive is unreadable"

hash=$(sha256sum <"$tmp" | cut -d' ' -f1)
printf '%s  %s\n' "$hash" "${final##*/}" >"$tmp.sha256"
mv -- "$tmp" "$final"
mv -- "$tmp.sha256" "$final.sha256"

size=$(stat -c %s -- "$final" | numfmt --to=iec)
log "backup ok: ${final##*/} ($size, $entries entries)"

# Rotation runs only after the new backup is safely in place.
backups_of_name
count=${#backups[@]}
if ((count > keep)); then
  for old in "${backups[@]:0:count-keep}"; do
    rm -f -- "$old" "$old.sha256"
    log "removed old backup ${old##*/}"
  done
fi
log "keeping $((count < keep ? count : keep)) backups of $name"
