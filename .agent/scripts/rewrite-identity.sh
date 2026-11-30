#!/usr/bin/env sh
#
# ***************************************************************************
# jetsam — detect junk and temporary files by name, and remove directory trees
# that contain nothing else
#
# rewrite-identity.sh: replaces an email address (and, if asked, the name
# beside it) in the authors, committers and taggers of a branch and its tags,
# re-signing what it rewrites and changing nothing else.
#
# Authors: Chris Morrison
#
# Copyright (C) 2026 Xanagobe Development Operations
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program.  If not, see https://www.gnu.org/licenses/.
# ***************************************************************************
#
# -----------------------------------------------------------------------------
# Behaviour summary
#
#   An identity lives inside the commit and tag objects themselves, and the
#   name of a commit is a hash of its tree, parents, identities, dates and
#   message: changing an address writes a new commit, which changes every
#   commit after it. This script rewrites the history with git's plumbing so
#   that each new commit has exactly the tree, the message and the dates of
#   the commit it replaces, and differs only in the identity and signature.
#
#   0. Checks, before anything else: not root; git and gpg present; the top
#      of a work tree, on the branch, with no merge, rebase, cherry-pick,
#      revert or bisection in progress; no other local branch or stash that
#      holds the old address (remote-tracking refs are left alone: they
#      follow the remote once the rewrite is pushed); a secret key that can
#      sign, with a valid user ID holding the new address (hosts such as
#      GitHub verify a signature only when the signer's key holds the
#      committer's address). The messages of the branch's commits and of
#      its annotated tags are searched for the old address (in any letter
#      case): a message is kept byte for byte, so an address in it (in a
#      Signed-off-by or Co-Authored-By trailer, say) would survive the
#      rewrite. Each commit and tag that holds it is listed, and the run
#      stops there, before anything is written, unless --keep-in-messages
#      says to rewrite the identities anyway and leave the messages as they
#      are.
#   1. Commits: every commit of the branch, oldest first, is recreated with
#      git commit-tree from its own tree, its rewritten parents, its message
#      byte for byte, and its author and committer dates to the second with
#      their time zones, the address (and name) replaced wherever it is the
#      author's or the committer's (in any letter case, as mail systems
#      compare addresses), and signed. A commit that needs no change
#      and whose parents did not change is kept as it is, with its signature.
#      A commit with a header the script cannot reproduce (an encoding, a
#      merged tag) stops the run.
#   2. Tags: every tag that points into the history is dealt with. An
#      annotated tag is recreated with its name, message and date, the tagger
#      rewritten as above, and signed: its payload is signed by gpg exactly as
#      git tag signs one, and written by git mktag, which checks its format.
#      Its message is everything after its header up to the signature git
#      appended to it, which begins at the LAST line that begins with a
#      signature marker (OpenPGP, X.509 or SSH), as git itself reads it: an
#      earlier marker is part of the message, quoted. A lightweight tag is
#      moved to the rewritten commit.
#   3. Verification, before any ref moves: each new commit has the old
#      commit's tree, message and dates, the expected identities and parents,
#      and a good signature; each new tag has the old tag's message (checked
#      first against git's own reading of the old tag, %(contents) without
#      %(contents:signature), so that the extraction cannot pass a loss of
#      its own), the expected object, type, name and tagger, and a good
#      signature; the old address, in any letter case, is no author,
#      committer or tagger of the rewritten history; and it is in no message
#      of it, unless --keep-in-messages allowed it to remain in the messages
#      that step 0 listed, which the log then names again.
#   4. Backup: every ref and object is written to a bundle in the .trash
#      folder of the project, .trash/<repository>-history.bundle.<YYYYMMDD
#      THHMMSS>, and the bundle is verified. "git clone <bundle>" brings the
#      old history back.
#   5. The branch and the tags move in one transaction (git update-ref
#      --stdin), each only if it still holds the value read before: all move,
#      or none does.
#   6. The repository's own configuration takes the new address (and name,
#      and key, where given), so that later commits carry it as well.
#
#   Steps 1 to 3 only add objects that nothing refers to yet; until step 5,
#   the repository is as it was. Nothing is pushed: the command to push, with
#   a lease on every value the remote is expected to hold, is printed at the
#   end. The working tree and the index are never touched: the rewritten
#   branch has the same tree as the old one.
#
#   With --dry-run, step 0 runs, followed by a report of what would be
#   rewritten; nothing is written, not even an object. Run a second time, the
#   script finds nothing left to rewrite, writes no backup and moves no ref:
#   it is idempotent.
#
#   Information goes to standard output and warnings and errors to standard
#   error, each line stamped in ISO 8601 and naming the script. A verbose log
#   is written to .agent/logs/ when the repository has an .agent folder
#   (ignored by git there), and inside the git folder otherwise; it is
#   appended to, never truncated.
#
# Exit status:
#   0  done, or nothing to do, or (with --dry-run) the plan was reported
#   1  usage error
#   2  failure, or the old address is in a message (without
#      --keep-in-messages); no ref was changed
# -----------------------------------------------------------------------------

set -eu
# pipefail is part of POSIX.1-2024; the dash of older Debian releases lacks
# it, so it is enabled where the shell supports it. No pipeline below ends in
# a command that stops reading early (such as grep -q or sed q), which
# pipefail would turn into a false failure through SIGPIPE: such commands
# read files instead.
# shellcheck disable=SC3040 # Guarded: enabled only where the shell has it.
if (set -o pipefail) 2>/dev/null
then
    set -o pipefail
fi

script_name='rewrite-identity.sh'
script_version='1.1.0'

# The temporary folder of the run, removed when the run ends.
work=''
# The verbose log of the run; empty until the repository is known.
log_file=''

# usage: print how to call the script.
usage() {
    cat <<EOF
Usage: ${script_name} --from ADDRESS --to ADDRESS [--name NAME] [--key KEY]
                           [--branch BRANCH] [--keep-in-messages] [--dry-run]

Replace the email address of --from (in any letter case) with that of --to
wherever it is an author, committer or tagger in the history of the branch
and its tags, re-sign every commit and tag that changes, and change nothing
else.
Messages are kept byte for byte: if the old address is in one (a trailer
such as Signed-off-by, say), the run lists it and stops before writing
anything, unless --keep-in-messages is given.

Options:
  --from ADDRESS      The address to replace (required).
  --to ADDRESS        The address to put in its place (required).
  --name NAME         Also replace the name beside the old address with NAME.
  --key KEY           The OpenPGP key to sign with (default: user.signingkey);
                      it must hold a valid user ID with the new address.
  --branch BRANCH     The branch to rewrite; it must be checked out (default:
                      the branch checked out).
  --keep-in-messages  Rewrite the identities even though the old address is
                      in a commit or tag message, where it then remains.
  -n, --dry-run       Change nothing; report what would be rewritten.
  -h, --help          Show this help, the version and the licence, and exit.
  -v, --version       Show the version and the licence, and exit.

Exit status: 0 done, 1 usage error, 2 failure (no ref was changed).
EOF
}

# version: print the version and the licence.
version() {
    cat <<EOF
${script_name} ${script_version} (jetsam)
Copyright (C) 2026 Xanagobe Development Operations
Licence GPLv3+: GNU GPL version 3 or later <https://www.gnu.org/licenses/gpl.html>.
This is free software: you are free to change and redistribute it.
There is NO WARRANTY, to the extent permitted by law.
EOF
}

# emit STREAM MESSAGE: print MESSAGE, stamped in ISO 8601 and naming the
# script, to standard output (STREAM out) or standard error (STREAM err), and
# to the log file once it is open.
emit() {
    stamp="$(date '+%Y-%m-%dT%H:%M:%S' || true)"
    line="${stamp} ${script_name}: $2"
    if [ "$1" = 'err' ]
    then
        printf '%s\n' "${line}" >&2
    else
        printf '%s\n' "${line}"
    fi
    if [ -n "${log_file}" ]
    then
        printf '%s\n' "${line}" >> "${log_file}"
    fi
}

# log MESSAGE: report information or progress (standard output).
log() {
    emit out "$*"
}

# warn MESSAGE: report a warning (standard error).
warn() {
    emit err "warning: $*"
}

# fail MESSAGE: report a failure (standard error) and stop with status 2.
fail() {
    emit err "error: $*"
    exit 2
}

# usage_error MESSAGE: report a mistake in the options and stop with status 1.
usage_error() {
    printf '%s: %s\n' "${script_name}" "$*" >&2
    printf "Try '%s --help' for more information.\n" "${script_name}" >&2
    exit 1
}

# cleanup: remove the temporary folder of the run.
cleanup() {
    if [ -n "${work}" ] && [ -d "${work}" ]
    then
        rm -rf -- "${work}"
    fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

# check_address OPTION VALUE: refuse anything but a plain address, so that
# nothing can break the "Name <address> <date>" form of an identity line.
check_address() {
    case "$2" in
        *[!A-Za-z0-9._%+@-]* | *@*@* | @* | *@) usage_error "$1 is not a plain email address: $2" ;;
        *@*) ;;
        *) usage_error "$1 is not an email address: $2" ;;
    esac
}

# fold_case TEXT: print TEXT with its ASCII capitals made small, for comparing
# addresses as mail systems do, without regard to letter case.
fold_case() {
    printf '%s' "$1" | LC_ALL=C tr 'ABCDEFGHIJKLMNOPQRSTUVWXYZ' 'abcdefghijklmnopqrstuvwxyz'
}

# map_identity NAME EMAIL: set mapped_name and mapped_email to the identity
# that NAME <EMAIL> becomes: rewritten if EMAIL is the old address in any
# letter case, unchanged otherwise.
map_identity() {
    mapped_name="$1"
    mapped_email="$2"
    if [ "$(fold_case "$2")" = "${from_folded}" ]
    then
        mapped_email="${to}"
        if [ -n "${new_name}" ]
        then
            mapped_name="${new_name}"
        fi
    fi
}

# commit_message OBJECT FILE: write the message of a commit to FILE: all that
# follows the first empty line, which ends the header (the continuation lines
# of a gpgsig header begin with a space, so none of them is empty).
commit_message() {
    git cat-file commit "$1" > "${work}/raw"
    sed '1,/^$/d' "${work}/raw" > "$2"
}

# signature_line FILE: print the number of the last line of FILE that begins
# with one of the markers that start a signature git appends to a tag
# (OpenPGP, X.509 and SSH), or 0 if none does. git splits a tag at the last
# such line (parse_signed_buffer in gpg-interface.c, which matches each
# marker as a prefix of the line), so an earlier one, quoted in the message,
# belongs to the message. LC_ALL=C makes awk read bytes, not characters.
signature_line() {
    LC_ALL=C awk '
        index($0, "-----BEGIN PGP SIGNATURE-----") == 1 ||
        index($0, "-----BEGIN PGP MESSAGE-----") == 1 ||
        index($0, "-----BEGIN SIGNED MESSAGE-----") == 1 ||
        index($0, "-----BEGIN SSH SIGNATURE-----") == 1 { last = NR }
        END { print last + 0 }' "$1"
}

# tag_message OBJECT FILE: write the message of an annotated tag to FILE,
# byte for byte: all that follows its header, up to the signature git
# appended to it, if any (see signature_line). sed keeps a missing final line
# break missing, so a message that lacks one is copied as it is.
tag_message() {
    git cat-file tag "$1" > "${work}/raw"
    signature_at="$(signature_line "${work}/raw")"
    if [ "${signature_at}" -gt 0 ]
    then
        sed -e "${signature_at},\$d" -e '1,/^$/d' "${work}/raw" > "$2"
    else
        sed '1,/^$/d' "${work}/raw" > "$2"
    fi
}

# git_tag_message TAG FILE: write the message of the annotated tag that
# refs/tags/TAG points at, as git itself reads it: %(contents) without
# %(contents:signature). It is an independent reading against which
# tag_message is checked, so that a message the extraction cut short cannot
# pass the verification (each output of for-each-ref ends with a line break
# of its own, which the subtraction cancels).
git_tag_message() {
    git for-each-ref --format='%(contents)' "refs/tags/$1" > "${work}/contents"
    git for-each-ref --format='%(contents:signature)' "refs/tags/$1" > "${work}/signature"
    contents_size="$(wc -c < "${work}/contents" | tr -d ' ')"
    signature_size="$(wc -c < "${work}/signature" | tr -d ' ')"
    if [ "${contents_size}" -lt 1 ] || [ "${signature_size}" -lt 1 ] || [ "${signature_size}" -gt "${contents_size}" ]
    then
        fail "verification: git's reading of tag $1 is not what was expected"
    fi
    dd if="${work}/contents" of="$2" bs=1 count="$((contents_size - signature_size))" 2>> "${log_file}" \
        || fail "verification: cannot read the message of tag $1 as git reads it"
}

# --- Options -----------------------------------------------------------------

from=''
to=''
new_name=''
key=''
key_given=0
branch=''
dry_run=0
keep_in_messages=0

while [ "$#" -gt 0 ]
do
    case "$1" in
        --from | --to | --name | --key | --branch)
            if [ "$#" -lt 2 ]
            then
                usage_error "$1 needs a value"
            fi
            case "$1" in
                --from) from="$2" ;;
                --to) to="$2" ;;
                --name) new_name="$2" ;;
                --key) key="$2"; key_given=1 ;;
                --branch) branch="$2" ;;
            esac
            shift 2
            ;;
        --from=*) from="${1#--from=}"; shift ;;
        --to=*) to="${1#--to=}"; shift ;;
        --name=*) new_name="${1#--name=}"; shift ;;
        --key=*) key="${1#--key=}"; key_given=1; shift ;;
        --branch=*) branch="${1#--branch=}"; shift ;;
        --keep-in-messages) keep_in_messages=1; shift ;;
        -n | --dry-run) dry_run=1; shift ;;
        -h | --help) usage; printf '\n'; version; exit 0 ;;
        -v | --version) version; exit 0 ;;
        --) shift; break ;;
        -*) usage_error "unknown option: $1" ;;
        *) usage_error "unexpected argument: $1" ;;
    esac
done
if [ "$#" -gt 0 ]
then
    usage_error "unexpected argument: $1"
fi
if [ -z "${from}" ] || [ -z "${to}" ]
then
    usage_error "both --from and --to are required"
fi
# An empty --key must not fall back silently to another key.
if [ "${key_given}" -eq 1 ] && [ -z "${key}" ]
then
    usage_error "--key needs a value"
fi
check_address --from "${from}"
check_address --to "${to}"
# The old address as map_identity compares it.
from_folded="$(fold_case "${from}")"
if [ "${from_folded}" = "$(fold_case "${to}")" ] && [ -z "${new_name}" ]
then
    usage_error "--from and --to are the same address, and no --name is given"
fi
# A name must fit "Name <address>": no angle brackets, no line breaks.
case "${new_name}" in
    *'<'* | *'>'* | *'
'*) usage_error "--name cannot contain '<', '>' or a line break" ;;
esac

# --- Step 0: checks ----------------------------------------------------------

# The rewritten objects would belong to root and lock the owner out.
if [ "$(id -u)" -eq 0 ]
then
    fail "must not be run as root"
fi
for tool in git gpg
do
    if ! command -v "${tool}" >/dev/null 2>&1
    then
        fail "${tool} is not installed"
    fi
done

top="$(git rev-parse --show-toplevel 2>/dev/null)" || fail "not inside a git work tree"
cd "${top}"
git_dir="$(git rev-parse --absolute-git-dir)"
stamp_now="$(date '+%Y%m%dT%H%M%S')"

# The log: .agent/logs (ignored by git) in a project, the git folder otherwise.
if [ -d "${top}/.agent" ]
then
    mkdir -p "${top}/.agent/logs"
    log_file="${top}/.agent/logs/rewrite-identity.${stamp_now}.log"
else
    log_file="${git_dir}/rewrite-identity.${stamp_now}.log"
fi
# Appended to, never truncated, so that a run in the same second keeps its log.
: >> "${log_file}"
log "version ${script_version}: in ${top}"
if [ "${dry_run}" -eq 1 ]
then
    log "dry run: nothing will be changed"
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/rewrite-identity.XXXXXX")" || fail "cannot create a temporary folder"
mkdir "${work}/map"

# An operation in progress would be confused by refs that move under it.
for state in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD BISECT_LOG rebase-merge rebase-apply
do
    if [ -e "${git_dir}/${state}" ]
    then
        fail "an operation is in progress (${state}); finish or abort it first"
    fi
done

current="$(git symbolic-ref --quiet --short HEAD)" || fail "HEAD is detached; check out the branch to rewrite"
if [ -z "${branch}" ]
then
    branch="${current}"
fi
if [ "${branch}" != "${current}" ]
then
    fail "the branch to rewrite (${branch}) must be checked out; HEAD is on ${current}"
fi
old_head="$(git rev-parse --verify --quiet "refs/heads/${branch}^{commit}")" || fail "no branch ${branch}"
log "branch ${branch} at ${old_head}"

# Another local branch, or a stash, holding the old address would keep it
# alive in the repository after the rewrite: refuse rather than leave it.
git for-each-ref --format='%(refname)' refs/heads refs/stash > "${work}/refs"
while IFS= read -r ref
do
    if [ "${ref}" = "refs/heads/${branch}" ]
    then
        continue
    fi
    git log --format='%ae%n%ce' "${ref}" > "${work}/identities"
    # In any letter case: an address that differs only in case is the same
    # mailbox to every mail system in use.
    if grep -F -x -i -q -e "${from}" "${work}/identities"
    then
        fail "${ref} also holds the old address; rewrite or remove it first"
    fi
done < "${work}/refs"

# The signing key: OpenPGP only, with its secret part here, and a valid user
# ID holding the new address.
if [ -z "${key}" ]
then
    key="$(git config --get user.signingkey || true)"
fi
if [ -z "${key}" ]
then
    fail "no signing key: pass --key, or set user.signingkey"
fi
signing_format="$(git config --get gpg.format || printf 'openpgp')"
if [ "${signing_format}" != 'openpgp' ]
then
    fail "gpg.format is ${signing_format}; only OpenPGP signing is supported"
fi
gpg_program="$(git config --get gpg.program || printf 'gpg')"
if ! "${gpg_program}" --list-secret-keys --with-colons -- "${key}" > "${work}/secret" 2>> "${log_file}"
then
    fail "no secret key ${key} in the keyring"
fi
"${gpg_program}" --list-keys --with-colons -- "${key}" > "${work}/public" 2>> "${log_file}" \
    || fail "cannot list the public key ${key}"
# Field 2 of a uid record is its validity: r (revoked) and e (expired) are
# of no use to a host that verifies signatures.
awk -F: '$1 == "uid" && $2 != "r" && $2 != "e" { print $10 }' "${work}/public" > "${work}/uids"
if ! grep -F -q -e "<${to}>" "${work}/uids"
then
    fail "key ${key} has no valid user ID with the address ${to}; add one (gpg --quick-add-uid) or pass --key"
fi
log "signing key ${key}: it holds a user ID with the new address"

git rev-list --reverse --topo-order "refs/heads/${branch}" > "${work}/commits"
commit_count="$(wc -l < "${work}/commits" | tr -d ' ')"
git for-each-ref --format='%(refname:strip=2) %(objecttype) %(objectname)' refs/tags > "${work}/tags"
log "${commit_count} commits in the history of ${branch}; $(wc -l < "${work}/tags" | tr -d ' ') tags in the repository"

# The messages. The rewrite keeps every message byte for byte, so an old
# address inside one (a Signed-off-by or Co-Authored-By trailer, say) would
# survive it. Commit messages are searched by git itself (a fixed string, in
# any letter case); the messages of the annotated tags of the history are
# read as tag_message reads them. Each hit is listed before anything is
# written, and the run stops unless --keep-in-messages allows it.
git log --fixed-strings --regexp-ignore-case --grep="${from}" --format='commit %H' "refs/heads/${branch}" > "${work}/in-messages"
git for-each-ref --merged="refs/heads/${branch}" --format='%(objecttype) %(objectname) %(refname:strip=2)' refs/tags > "${work}/history-tags"
while IFS=' ' read -r scan_type scan_object scan_name
do
    if [ "${scan_type}" = 'tag' ]
    then
        tag_message "${scan_object}" "${work}/scan"
        if grep -F -i -q -e "${from}" "${work}/scan"
        then
            printf 'tag %s\n' "${scan_name}" >> "${work}/in-messages"
        fi
    fi
done < "${work}/history-tags"
in_messages="$(wc -l < "${work}/in-messages" | tr -d ' ')"
if [ "${in_messages}" -gt 0 ]
then
    while IFS= read -r where
    do
        warn "the old address is in the message of ${where}"
    done < "${work}/in-messages"
    if [ "${in_messages}" -eq 1 ]
    then
        messages_phrase='1 message'
    else
        messages_phrase="${in_messages} messages"
    fi
    if [ "${keep_in_messages}" -eq 0 ]
    then
        fail "the old address is in ${messages_phrase} (listed above), which this script keeps byte for byte, so it would remain published there; nothing was written. Pass --keep-in-messages to rewrite the identities and leave the messages as they are"
    fi
    warn "--keep-in-messages: the old address will remain in ${messages_phrase}"
else
    log "messages: the old address is in no commit or tag message"
fi

# --- Step 1: commits -----------------------------------------------------------

rewritten=0
kept=0
: > "${work}/pairs"
while IFS= read -r old
do
    # Only the headers this script reproduces are allowed: anything else
    # would be lost by the rewrite.
    git cat-file commit "${old}" > "${work}/raw"
    sed '/^$/q' "${work}/raw" > "${work}/header"
    if grep -v -E '^(tree|parent|author|committer|gpgsig|gpgsig-sha256) |^ |^$' "${work}/header" > "${work}/unknown"
    then
        fail "commit ${old} has a header this script cannot reproduce: $(sed -n 1p "${work}/unknown")"
    fi

    # The identities and dates, one to a line; a raw date is "<seconds> <zone>".
    git log -1 --format='%an%n%ae%n%ad%n%cn%n%ce%n%cd' --date=raw "${old}" > "${work}/identity"
    {
        IFS= read -r a_name; IFS= read -r a_email; IFS= read -r a_date
        IFS= read -r c_name; IFS= read -r c_email; IFS= read -r c_date
    } < "${work}/identity"
    map_identity "${a_name}" "${a_email}"
    n_a_name="${mapped_name}"
    n_a_email="${mapped_email}"
    map_identity "${c_name}" "${c_email}"
    n_c_name="${mapped_name}"
    n_c_email="${mapped_email}"

    # The parents, each replaced by what it became.
    parent_options=''
    parents_changed=0
    for parent in $(git log -1 --format=%P "${old}")
    do
        new_parent="$(cat "${work}/map/${parent}")"
        if [ "${new_parent}" != "${parent}" ]
        then
            parents_changed=1
        fi
        parent_options="${parent_options} -p ${new_parent}"
    done

    if [ "${n_a_name}" = "${a_name}" ] && [ "${n_a_email}" = "${a_email}" ] \
        && [ "${n_c_name}" = "${c_name}" ] && [ "${n_c_email}" = "${c_email}" ] \
        && [ "${parents_changed}" -eq 0 ]
    then
        # Nothing to change: the commit stays, with its signature.
        printf '%s\n' "${old}" > "${work}/map/${old}"
        kept=$((kept + 1))
        continue
    fi

    if [ "${dry_run}" -eq 1 ]
    then
        # A placeholder that differs from the old name, so that the children
        # of this commit are counted as rewritten too.
        new="rewritten-${old}"
    else
        commit_message "${old}" "${work}/message"
        tree="$(git rev-parse "${old}^{tree}")"
        # The "@" makes git read the date exactly as stored: seconds since the
        # epoch and the zone it was recorded in.
        # shellcheck disable=SC2086 # The parent options are split on purpose.
        new="$(GIT_AUTHOR_NAME="${n_a_name}" GIT_AUTHOR_EMAIL="${n_a_email}" GIT_AUTHOR_DATE="@${a_date}" \
            GIT_COMMITTER_NAME="${n_c_name}" GIT_COMMITTER_EMAIL="${n_c_email}" GIT_COMMITTER_DATE="@${c_date}" \
            git commit-tree ${parent_options} -S"${key}" -F "${work}/message" "${tree}" 2>> "${log_file}")" \
            || fail "commit ${old} could not be rewritten (see ${log_file})"
        log "commit ${old} -> ${new}"
    fi
    printf '%s\n' "${new}" > "${work}/map/${old}"
    printf '%s %s\n' "${old}" "${new}" >> "${work}/pairs"
    rewritten=$((rewritten + 1))
done < "${work}/commits"

new_head="$(cat "${work}/map/${old_head}")"
log "commits: ${rewritten} to rewrite, ${kept} kept"

# --- Step 2: tags --------------------------------------------------------------

: > "${work}/tag-updates"
: > "${work}/tag-pairs"
tags_rewritten=0
while IFS=' ' read -r tag_name tag_type tag_object
do
    # Tags outside the history of the branch are left alone.
    target="$(git rev-parse --verify --quiet "${tag_object}^{commit}" || true)"
    if [ -z "${target}" ] || [ ! -f "${work}/map/${target}" ]
    then
        continue
    fi
    new_target="$(cat "${work}/map/${target}")"

    if [ "${tag_type}" = 'commit' ]
    then
        # A lightweight tag holds no identity: it only has to follow.
        if [ "${new_target}" != "${target}" ]
        then
            printf 'update refs/tags/%s %s %s\n' "${tag_name}" "${new_target}" "${tag_object}" >> "${work}/tag-updates"
            tags_rewritten=$((tags_rewritten + 1))
            log "lightweight tag ${tag_name}: ${target} -> ${new_target}"
        fi
        continue
    fi
    if [ "${tag_type}" != 'tag' ]
    then
        fail "tag ${tag_name} points at a ${tag_type}; not supported"
    fi
    git cat-file tag "${tag_object}" > "${work}/raw"
    if [ "$(sed -n '1s/^object //p' "${work}/raw")" != "${target}" ]
    then
        fail "tag ${tag_name} points at another tag; not supported"
    fi

    git for-each-ref --format='%(taggername)%0a%(taggeremail:trim)%0a%(taggerdate:raw)' "refs/tags/${tag_name}" > "${work}/identity"
    {
        IFS= read -r t_name; IFS= read -r t_email; IFS= read -r t_date
    } < "${work}/identity"
    map_identity "${t_name}" "${t_email}"
    if [ "${mapped_name}" = "${t_name}" ] && [ "${mapped_email}" = "${t_email}" ] && [ "${new_target}" = "${target}" ]
    then
        continue
    fi
    tags_rewritten=$((tags_rewritten + 1))
    if [ "${dry_run}" -eq 1 ]
    then
        log "tag ${tag_name} would be recreated"
        continue
    fi

    # The payload git tag would have written, signed as git tag signs it
    # (a detached, armoured signature appended to the payload).
    tag_message "${tag_object}" "${work}/tag-message"
    {
        printf 'object %s\n' "${new_target}"
        printf 'type commit\n'
        printf 'tag %s\n' "${tag_name}"
        printf 'tagger %s <%s> %s\n' "${mapped_name}" "${mapped_email}" "${t_date}"
        printf '\n'
        cat "${work}/tag-message"
    } > "${work}/tag-payload"
    "${gpg_program}" -bsau "${key}" < "${work}/tag-payload" > "${work}/tag-signature" 2>> "${log_file}" \
        || fail "gpg could not sign tag ${tag_name} (see ${log_file})"
    cat "${work}/tag-payload" "${work}/tag-signature" > "${work}/tag-object"
    new_tag="$(git mktag < "${work}/tag-object" 2>> "${log_file}")" \
        || fail "git mktag refused tag ${tag_name} (see ${log_file})"
    printf 'update refs/tags/%s %s %s\n' "${tag_name}" "${new_tag}" "${tag_object}" >> "${work}/tag-updates"
    printf '%s %s %s %s\n' "${tag_name}" "${tag_object}" "${new_tag}" "${new_target}" >> "${work}/tag-pairs"
    log "tag ${tag_name}: ${tag_object} -> ${new_tag}"
done < "${work}/tags"
log "tags: ${tags_rewritten} to update"

# --- The dry run ends here -------------------------------------------------------

if [ "${dry_run}" -eq 1 ]
then
    settings='user.email'
    if [ -n "${new_name}" ]
    then
        settings="${settings}, user.name"
    fi
    if [ "${key_given}" -eq 1 ]
    then
        settings="${settings}, user.signingkey"
    fi
    log "would rewrite ${rewritten} of ${commit_count} commits and update ${tags_rewritten} tags,"
    log "keeping a backup in .trash, and would set ${settings} in the repository's configuration;"
    log "nothing was changed"
    exit 0
fi

changed=1
if [ "${new_head}" = "${old_head}" ] && [ ! -s "${work}/tag-updates" ]
then
    changed=0
    log "nothing to rewrite: the old address is not in the history"
fi

# --- Step 3: verification ----------------------------------------------------------

# verify_commits: check every rewritten commit against the one it replaces.
verify_commits() {
    while IFS=' ' read -r old new
    do
        [ "$(git rev-parse "${old}^{tree}")" = "$(git rev-parse "${new}^{tree}")" ] \
            || fail "verification: ${new} has another tree than ${old}"
        commit_message "${old}" "${work}/old-message"
        commit_message "${new}" "${work}/new-message"
        cmp -s "${work}/old-message" "${work}/new-message" \
            || fail "verification: ${new} has another message than ${old}"
        [ "$(git log -1 --format='%ad %cd' --date=raw "${old}")" = "$(git log -1 --format='%ad %cd' --date=raw "${new}")" ] \
            || fail "verification: ${new} has other dates than ${old}"
        git log -1 --format='%an%n%ae%n%cn%n%ce' "${old}" > "${work}/identity"
        {
            IFS= read -r a_name; IFS= read -r a_email; IFS= read -r c_name; IFS= read -r c_email
        } < "${work}/identity"
        map_identity "${a_name}" "${a_email}"
        expected="${mapped_name}|${mapped_email}"
        map_identity "${c_name}" "${c_email}"
        expected="${expected}|${mapped_name}|${mapped_email}"
        [ "$(git log -1 --format='%an|%ae|%cn|%ce' "${new}")" = "${expected}" ] \
            || fail "verification: ${new} does not have the expected identities"
        expected=''
        for parent in $(git log -1 --format=%P "${old}")
        do
            expected="${expected} $(cat "${work}/map/${parent}")"
        done
        [ "$(git log -1 --format=%P "${new}")" = "${expected# }" ] \
            || fail "verification: ${new} does not have the expected parents"
        git verify-commit "${new}" >> "${log_file}" 2>&1 \
            || fail "verification: the signature of ${new} does not verify"
    done < "${work}/pairs"
}

# verify_tags: check every recreated tag against the one it replaces.
verify_tags() {
    while IFS=' ' read -r tag_name tag_object new_tag new_target
    do
        # The extraction first, against git's own reading of the old tag
        # (its ref still points at it): a message cut short would otherwise
        # be cut the same way in both tags and pass.
        tag_message "${tag_object}" "${work}/old-message"
        git_tag_message "${tag_name}" "${work}/git-message"
        cmp -s "${work}/old-message" "${work}/git-message" \
            || fail "verification: the message of tag ${tag_name} was not read as git reads it"
        tag_message "${new_tag}" "${work}/new-message"
        cmp -s "${work}/old-message" "${work}/new-message" \
            || fail "verification: tag ${tag_name} has another message"
        # The header of the new tag, line for line: object, type, name, and
        # the tagger as map_identity makes it, with the old date.
        git for-each-ref --format='%(taggername)%0a%(taggeremail:trim)%0a%(taggerdate:raw)' "refs/tags/${tag_name}" > "${work}/identity"
        {
            IFS= read -r t_name; IFS= read -r t_email; IFS= read -r t_date
        } < "${work}/identity"
        map_identity "${t_name}" "${t_email}"
        git cat-file tag "${new_tag}" > "${work}/raw"
        sed '/^$/q' "${work}/raw" > "${work}/header"
        printf 'object %s\ntype commit\ntag %s\ntagger %s <%s> %s\n\n' \
            "${new_target}" "${tag_name}" "${mapped_name}" "${mapped_email}" "${t_date}" > "${work}/expected-header"
        cmp -s "${work}/header" "${work}/expected-header" \
            || fail "verification: tag ${tag_name} does not have the expected object, type, name and tagger"
        git verify-tag "${new_tag}" >> "${log_file}" 2>&1 \
            || fail "verification: the signature of tag ${tag_name} does not verify"
    done < "${work}/tag-pairs"
}

# verify_taggers: check that no annotated tag of the rewritten history,
# recreated or left as it was, has the old address (in any letter case) as
# its tagger.
verify_taggers() {
    while IFS=' ' read -r tag_name tag_type tag_object
    do
        if [ "${tag_type}" != 'tag' ]
        then
            continue
        fi
        target="$(git rev-parse --verify --quiet "${tag_object}^{commit}" || true)"
        if [ -z "${target}" ] || [ ! -f "${work}/map/${target}" ]
        then
            continue
        fi
        # The object the tag will point at: the recreated one, if any.
        final="$(awk -v name="${tag_name}" '$1 == name { print $3; exit }' "${work}/tag-pairs")"
        if [ -z "${final}" ]
        then
            final="${tag_object}"
        fi
        git cat-file tag "${final}" > "${work}/raw"
        sed -n -e '/^$/q' -e 's/^tagger .*<\(.*\)> [0-9]* [-+][0-9]*$/\1/p' "${work}/raw" > "${work}/tagger"
        if grep -F -x -i -q -e "${from}" "${work}/tagger"
        then
            fail "verification: tag ${tag_name} still has the old address as its tagger"
        fi
    done < "${work}/tags"
}

# verify_messages: check that the rewritten history holds the old address in
# exactly as many commit messages as step 0 found (none, unless
# --keep-in-messages allowed them), and name them again; the tag messages are
# compared one by one in verify_tags.
verify_messages() {
    git log --fixed-strings --regexp-ignore-case --grep="${from}" --format='commit %H' "${new_head}" > "${work}/in-new-messages"
    before="$(grep -c '^commit ' "${work}/in-messages" || true)"
    after="$(wc -l < "${work}/in-new-messages" | tr -d ' ')"
    if [ "${after}" != "${before}" ]
    then
        fail "verification: the old address is in ${after} commit messages of the rewritten history, against ${before} before"
    fi
    while IFS= read -r where
    do
        warn "the old address remains, as --keep-in-messages allowed, in the message of ${where}"
    done < "${work}/in-new-messages"
}

if [ "${changed}" -eq 1 ]
then
    verify_commits
    verify_tags
    # No author or committer of the rewritten history holds the old address,
    # in any letter case.
    git log --format='%ae%n%ce' "${new_head}" > "${work}/identities"
    if grep -F -x -i -q -e "${from}" "${work}/identities"
    then
        fail "verification: the old address (in some letter case) is still an author or committer in the rewritten history"
    fi
    verify_taggers
    verify_messages
    log "verified: trees, messages, dates, identities, taggers, parents and signatures"
fi

# --- Step 4: backup --------------------------------------------------------------

if [ "${changed}" -eq 1 ]
then
    mkdir -p "${top}/.trash"
    bundle="${top}/.trash/$(basename "${top}")-history.bundle.${stamp_now}"
    if [ -e "${bundle}" ]
    then
        fail "the backup ${bundle} exists already"
    fi
    git bundle create "${bundle}" --all >> "${log_file}" 2>&1 || fail "the backup bundle could not be written"
    git bundle verify "${bundle}" >> "${log_file}" 2>&1 || fail "the backup bundle does not verify"
    log "backup: ${bundle}"
fi

# --- Step 5: one transaction for the branch and the tags -------------------------

if [ "${changed}" -eq 1 ]
then
    {
        printf 'start\n'
        printf 'update refs/heads/%s %s %s\n' "${branch}" "${new_head}" "${old_head}"
        cat "${work}/tag-updates"
        printf 'prepare\n'
        printf 'commit\n'
    } > "${work}/transaction"
    cat "${work}/transaction" >> "${log_file}"
    git update-ref -m "${script_name}: identity rewritten" --stdin < "${work}/transaction" >> "${log_file}" 2>&1 \
        || fail "the refs could not be updated; none was changed (see ${log_file})"
    log "branch ${branch}: ${old_head} -> ${new_head}"
fi

# --- Step 6: the repository's configuration --------------------------------------

git config --local user.email "${to}"
if [ -n "${new_name}" ]
then
    git config --local user.name "${new_name}"
fi
if [ "${key_given}" -eq 1 ]
then
    git config --local user.signingkey "${key}"
fi
log "configuration: later commits carry the new identity"

# --- The push, left to a person ----------------------------------------------------

if [ "${changed}" -eq 1 ]
then
    {
        printf 'git push --atomic \\\n'
        printf '    --force-with-lease=refs/heads/%s:%s \\\n' "${branch}" "${old_head}"
        while IFS=' ' read -r _verb ref _new_value old_value
        do
            printf '    --force-with-lease=%s:%s \\\n' "${ref}" "${old_value}"
        done < "${work}/tag-updates"
        printf '    <remote> refs/heads/%s' "${branch}"
        while IFS=' ' read -r _verb ref _new_value _old_value
        do
            printf ' %s' "${ref}"
        done < "${work}/tag-updates"
        printf '\n'
    } > "${work}/push"
    log "to publish the rewrite (each lease checks that the remote still holds the old value):"
    # The command itself, unstamped, so that it can be copied as it is.
    cat "${work}/push"
    cat "${work}/push" >> "${log_file}"
fi
log "done; log: ${log_file}"
