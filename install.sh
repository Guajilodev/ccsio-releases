#!/usr/bin/env bash
# install.sh — the public ccsio installer (odd/tasks/distribution.md, S1/S2/S4/S9/S10).
#
# What it promises, in the order it does it:
#
#   1. reads manifest.json, manifest.json.sig and allowed_signers from a channel that
#      holds artifacts and no source;
#   2. verifies the signature over the exact manifest bytes, with the recipe proven by
#      hand in Log L4:
#        ssh-keygen -Y verify -f allowed_signers -I <principal> -n ccsio-release \
#          -s manifest.json.sig < manifest.json
#      against the trust list EMBEDDED in this script, which the publisher wrote, and
#      never against the list the channel serves: whoever controls a channel can write a
#      self-consistent allowed_signers, which is how E9 was found (S11, Log L10);
#   3. verifies the sha256 that the verified manifest declares for this platform's
#      tarball, and that the archive holds one binary and no path that escapes;
#   4. extracts under <root>/tmp, and only moves a complete version into
#      versions/<ver>/ once every check above passed;
#   5. finishes only when the name `ccsio` on the caller's PATH reaches the build this run
#      wrote, recognizing the bin directory it was given even through a symlink. What it
#      reaches instead — somebody else's file, or a launcher pinned to a build this run did
#      not install — is named, with its own exit code and the command that fixes it, and is
#      never deleted or overwritten (S12, E11).
#
# A version pointer is the only thing that ever changes in place: <root>/current points
# at versions/<ver>, and <bin-dir>/ccsio is a symlink to a launcher that reads that
# pointer. Nothing running is overwritten, so going back a version is a pointer move and
# not a download.
#
# Every refusal says why, in one line, with its own exit code, and happens before a
# single byte is written. It never escalates privileges, it installs no dependency, and it
# writes nowhere outside the install root and the bin directory it was given.
set -euo pipefail

PROGRAM=ccsio
NAMESPACE=ccsio-release
PRINCIPAL=${CCSIO_RELEASE_PRINCIPAL:-release@ccsio.ai}
# The releases repo: artifacts only, no source, readable without a token. The source repo
# stays private (S1, and L8 of odd/tasks/semver.md).
DEFAULT_CHANNEL=https://raw.githubusercontent.com/Guajilodev/ccsio-releases/main

# One exit code per refusal, so a script can tell a tampered artifact from a dead mirror.
E_USAGE=2      # bad argument, unusable channel address, nowhere to install
E_TOOL=3       # a tool this installer cannot do without is missing
E_CHANNEL=4    # the channel did not serve something it must
E_NO_SIGNERS=5 # no allowed_signers: there is no anchor to verify against
E_UNSIGNED=6   # no manifest.json.sig: an unsigned manifest is only a request to trust it
E_KEY=7        # signed by a key the trust list does not name
E_ALTERED=8    # the signature does not cover these bytes
E_NAMESPACE=9  # not the ccsio-release namespace, in the trust list or in the signature
E_SHA=10       # the download does not hash to what the manifest declares
E_PLATFORM=11  # no artifact for this os/arch
E_EXISTS=12    # a different build already holds this version directory
E_ARTIFACT=13  # unusable artifact: a name this script will not fetch, or an escaping path
E_SHIM=14      # the name on PATH is somebody else's file
E_VERSION=15   # the channel does not offer that version
E_MANIFEST=16  # not a ccsio release manifest
E_PRINCIPAL=17 # the trust list names no key for our principal
E_SHADOW=18    # a different ccsio wins the name on PATH
E_NOTROOT=19   # --uninstall was pointed at something this installer did not create
E_LEFTOVER=20  # the installation went, but the root still holds what it did not write
E_REPORTS=21   # the build in the artifact does not report the version the manifest declares

# The trust region below is bounded by two marker lines: this prefix plus "begin", and
# this prefix plus "end". The prefix is spelled once, here, so that each marker line
# appears exactly once in this file, which is what lets scripts/publish-channel.sh count
# them and refuse an installer whose region it cannot fill.
TRUST_MARK='@ccsio:trust-list:'

# ---------------------------------------------------------------------------
# the trust list this copy of install.sh decides with (S11)
# ---------------------------------------------------------------------------
#
# The release trust list, one allowed_signers line per accepted release key, burned in by
# scripts/publish-channel.sh from the repository's internal/release/allowed_signers when it
# copies this file into the channel. The committed file keeps the region below EMPTY on
# purpose: an installer read out of the source tree verifies no channel and says so, which
# is the same fail-closed rule the anchor compiled into the binary follows (S6). Nobody
# fills this in by hand, and it is never taken from the channel being verified: whoever can
# write into a channel can write a self-consistent allowed_signers, a manifest signed to
# match it, and a shell script wearing a version number, which is how E9 was found in the
# rehearsal (Log L10). CCSIO_ALLOWED_SIGNERS=<file> overrides whatever is here, for a test
# or for someone who keeps their own copy of the anchor.
#
# The quoted heredoc is what makes the region data instead of code: the lines between the
# two markers are never executed, only copied out into a file for ssh-keygen -Y verify.
# Changing the markers, the delimiter CCSIO_TRUST_LIST, or this assignment breaks
# scripts/publish-channel.sh, which refuses to publish an installer whose region it cannot
# fill and verify.
EMBEDDED_TRUST_LIST=$(cat <<'CCSIO_TRUST_LIST'
#@ccsio:trust-list:begin
release@ccsio.ai namespaces="ccsio-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEBVE9g2g+OzfQHjtqhRafKdejYkkif8xUweQf04366O ccsio-release-2026
#@ccsio:trust-list:end
CCSIO_TRUST_LIST
)

WORK=""
OPT_VERSION=""
OPT_LIST=0
OPT_UNINSTALL=0
OPT_DIRS_EMPTY=''
ROOT=""
BIN_DIR=""
CHANNEL=""
DLMODE=""
REMOTE=0
SIGNERS=""
MANIFEST=""
SIG_FILE=""
VERSION=""
OS=""
ARCH=""
PROBE_TICKS=50 # answers(): a five-second deadline counted here, not delegated to `timeout`
SAID=''        # answers_this_version(): what the last probe answered
SAID_STATUS=0  # answers_this_version(): and how it exited

say() { printf 'install: %s\n' "$*" >&2; }

die() {
	local code=$1
	shift
	printf 'install: %s\n' "$*" >&2
	exit "$code"
}

# The scratch directory is the only thing this script may leave behind by accident, so it
# goes on every path out, including a signal.
cleanup() {
	if [ -n "$WORK" ] && [ -d "$WORK" ]; then
		rm -rf -- "$WORK"
	fi
}
trap cleanup EXIT

usage() {
	cat <<EOF
install.sh — install the ccsio CLI from its release channel, without npm and without a
token: the channel serves artifacts only, and this script verifies them before it writes.

Usage:
  ./install.sh [--version <x>] [--list] [--root <dir>] [--bin-dir <dir>] [--help]
  ./install.sh --uninstall [--root <dir>] [--bin-dir <dir>] [--help]

What is verified before anything is written:
  signature   manifest.json carries a signature for the '$NAMESPACE' namespace made by a
              key that the trust list names for '$PRINCIPAL', checked with
              ssh-keygen -Y verify -f <trust list> -I $PRINCIPAL -n $NAMESPACE
  trust list  WHERE THE ANCHOR COMES FROM: the release keys embedded in this copy of
              install.sh, written into its marked region by scripts/publish-channel.sh from
              the release repository's internal/release/allowed_signers. The channel also
              serves an allowed_signers, and this script reads it, compares it and reports a
              difference on stderr; but it is not the channel that decides, because a channel
              that may name its own keys can sign anything with them (S11, E9). The
              committed scripts/install.sh keeps that region empty, so an installer read out
              of the source tree verifies no channel and says so; the only other list this
              script decides with is a checkout's own internal/release/allowed_signers, the
              file the ccsio binary embeds (S6). CCSIO_ALLOWED_SIGNERS=<path> outranks both.
  sha256      the tarball this platform is about to run hashes to what the verified
              manifest declares, with sha256sum (or shasum -a 256)
  archive     the tarball holds paths that stay inside its own directory, and exactly one
              '$PROGRAM' binary
  the build   running the '$PROGRAM' in that tarball answers with the version the manifest
              declares; the signature says which bytes the channel published, and this says
              the published build is the version it claims (see exit 21)
  the name    once it is written, the first $PROGRAM on your PATH is the file this run
              installed, and running it answers with that version; see exit 18

Where it writes, and nowhere else:
  <root>/versions/<version>/$PROGRAM   one directory per version, side by side
  <root>/current                      the number of the version in use
  <root>/bin/$PROGRAM                  the launcher that reads that number
  <bin-dir>/$PROGRAM                    a symlink to that launcher
  <root>/tmp                          scratch, removed on the way out either way

Defaults: <root> is \$HOME/.ccsio and <bin-dir> is \$HOME/.local/bin, so an install needs
no arguments and no privileges.

Options:
  --version <x>   install x rather than the version the channel offers as current
  --list          print what the channel offers, and install nothing
  --uninstall     remove the installation under <root> and the symlink in <bin-dir>, and
                  nothing else: it reads no channel, needs no tool, and never touches your
                  configuration (see exit 19 and 20)
  --root <dir>    install root (default \$HOME/.ccsio, or CCSIO_ROOT)
  --bin-dir <dir> where the name on PATH goes (default \$HOME/.local/bin, CCSIO_BIN_DIR)
  -h, --help      this text

Environment:
  CCSIO_CHANNEL_URL   the channel to read; the default is
                      $DEFAULT_CHANNEL
  CCSIO_ROOT          the install root
  CCSIO_BIN_DIR       the directory holding the name on PATH
  CCSIO_ALLOWED_SIGNERS  a trust list to decide with instead of the one embedded in this
                      script; it outranks the embedded list and the channel's copy
  CCSIO_RELEASE_PRINCIPAL  the identity the trust list is read for (default $PRINCIPAL)

Exit codes:
  0 installed, or already installed       9  not the release namespace
  2 bad argument or channel address       10  sha256 mismatch
  3 a required tool is missing            11  no artifact for this platform
  4 the channel served nothing            12  a different build holds that version
  5 no allowed_signers to verify with     13  unusable artifact
  6 manifest not signed                   14  the name on PATH is not ours to replace
  7 signed by an untrusted key            15  that version is not offered
  8 manifest altered after signing        16  malformed manifest
                                          17  no key for our principal
                                          18  the name does not reach this build
                                          19  not a ccsio installation to remove
                                          20  removed, but something it did not write is left
                                          21  the build is not the version it claims

  5 is left without an anchor in either of two ways: this copy of install.sh carries an
  empty embedded trust list (the committed script, read from a source tree, verifies no
  channel), or its marked region has been edited and cannot be read as one.

  14 is about the file in the bin directory: a $PROGRAM already there that is not our
  launcher is refused and left alone. 18 is about the name: the install is complete on
  disk, but running the first $PROGRAM your PATH reaches does not answer with the version
  this run installed — somebody else's file wins the name, or a launcher was pinned or
  written by hand to reach another build. The message prints its full path, what it answers
  to --version, and the command that fixes it. install.sh will not delete or overwrite that
  file; it names it.

  21 is about the artifact itself, and happens before anything is written: the verified
  manifest declares a version, and the $PROGRAM inside the artifact the manifest names does
  not answer with it, so the bytes are not the build the channel says they are. Nothing is
  installed. The signature cannot catch this one on its own: it covers the manifest, and the
  sha256 covers these bytes — neither is a claim about what the build reports.

  --uninstall deletes only what it can prove this installer wrote: a versions/<ver>/
  holding a regular $PROGRAM, <root>/bin/$PROGRAM when it carries this launcher's mark,
  <root>/current as a regular file, its own scratch, and <root> itself once it is empty.
  The name in <bin-dir> goes only when it is a symlink resolving inside <root>. 19 means
  nothing there was written by this installer, so nothing was deleted; 20 means the
  installation went but <root> still holds files it did not write, which are named and
  left alone. Your configuration is not part of the installation: ~/.config/ccsio and the
  ccsio provider in each harness's models.json were written by 'ccsio setup' and are not
  removed, because this installer does not know where each harness reads.

From the channel, read it first and then run it:
  curl -fsSL "\$CCSIO_CHANNEL/install.sh" -o install.sh
  ./install.sh
EOF
}

# ---------------------------------------------------------------------------
# arguments and addresses
# ---------------------------------------------------------------------------

valid_version() {
	# A version becomes a directory name here and a file name on the channel, so it has
	# to be a version and not a path.
	case $1 in
	[0-9]*) ;;
	*) return 1 ;;
	esac
	case $1 in
	*[!0-9A-Za-z._+-]*) return 1 ;;
	esac
	[ "${#1}" -le 64 ]
}

need_value() {
	# need_value <flag> <arguments left>
	[ "$2" -ge 2 ] || die "$E_USAGE" "$1 needs a value"
}

absolute() {
	# absolute <path> — no cd, so it works for a directory that does not exist yet
	case $1 in
	/*) printf '%s\n' "$1" ;;
	*) printf '%s\n' "$PWD/$1" ;;
	esac
}

note_dir_flag() {
	# note_dir_flag <option> <value> — remember an option that was given an EMPTY value. Both
	# spellings (--root "" and --root=) go through here, and that is the point: the first
	# version of this guard covered the two-argument spelling only, and `--root "$VAR"` with
	# VAR unset arrives as `--root=`, fell through to the default and deleted ~/.ccsio. A rule
	# that has to be repeated per spelling is a rule that will be forgotten in one of them.
	if [ -z "$2" ]; then
		OPT_DIRS_EMPTY="${OPT_DIRS_EMPTY:+$OPT_DIRS_EMPTY }$1"
	fi
}

parse_args() {
	while [ "$#" -gt 0 ]; do
		case $1 in
		-h | --help)
			usage
			exit 0
			;;
		--version)
			need_value "$1" "$#"
			OPT_VERSION=$2
			shift 2
			;;
		--version=*)
			OPT_VERSION=${1#*=}
			shift
			;;
		--list)
			OPT_LIST=1
			shift
			;;
		--uninstall)
			OPT_UNINSTALL=1
			shift
			;;
		--root)
			need_value "$1" "$#"
			ROOT=$2
			note_dir_flag --root "$ROOT"
			shift 2
			;;
		--root=*)
			ROOT=${1#*=}
			note_dir_flag --root "$ROOT"
			shift
			;;
		--bin-dir)
			need_value "$1" "$#"
			BIN_DIR=$2
			note_dir_flag --bin-dir "$BIN_DIR"
			shift 2
			;;
		--bin-dir=*)
			BIN_DIR=${1#*=}
			note_dir_flag --bin-dir "$BIN_DIR"
			shift
			;;
		--)
			shift
			[ "$#" -eq 0 ] || die "$E_USAGE" "unknown argument: $1"
			;;
		*)
			die "$E_USAGE" "unknown argument: $1 (--help lists them)"
			;;
		esac
	done
	if [ -n "$OPT_VERSION" ] && ! valid_version "$OPT_VERSION"; then
		die "$E_USAGE" "invalid --version value: $OPT_VERSION (a version is a number like 0.2.0, not a path)"
	fi
	# An empty value is not a value, and on a deleting run the difference between "$HOME/.ccsio"
	# and "the default root" is somebody's installation: install may fall back, --uninstall
	# does not. `--root "$VAR"` with VAR unset is the shape that reaches this.
	if [ "$OPT_UNINSTALL" = 1 ] && [ -n "$OPT_DIRS_EMPTY" ]; then
		die "$E_USAGE" "--uninstall got an empty value for $OPT_DIRS_EMPTY: this run deletes what it is pointed at and will not fall back to a default"
	fi
	if [ "$OPT_UNINSTALL" = 1 ] && { [ -n "$OPT_VERSION" ] || [ "$OPT_LIST" = 1 ]; }; then
		die "$E_USAGE" "--uninstall removes an installation and takes no --version and no --list: it never reads the channel, so there is nothing to choose (--help lists the flags)"
	fi
}

resolve_dirs() {
	[ -n "$ROOT" ] || ROOT=${CCSIO_ROOT:-}
	[ -n "$BIN_DIR" ] || BIN_DIR=${CCSIO_BIN_DIR:-}
	if [ -z "$ROOT" ] || [ -z "$BIN_DIR" ]; then
		[ -n "${HOME:-}" ] ||
			die "$E_USAGE" "no home to install into: set HOME, or pass --root and --bin-dir"
		[ -n "$ROOT" ] || ROOT=$HOME/.ccsio
		[ -n "$BIN_DIR" ] || BIN_DIR=$HOME/.local/bin
	fi
	# A leading ~ is expanded here rather than by the shell: the installer runs under
	# set -u, and a case pattern is not a place where tilde expansion happens.
	if [ "$ROOT" = "~" ]; then
		ROOT=$HOME
	elif [ "${ROOT#~/}" != "$ROOT" ]; then
		ROOT=$HOME/${ROOT#~/}
	fi
	if [ "$BIN_DIR" = "~" ]; then
		BIN_DIR=$HOME
	elif [ "${BIN_DIR#~/}" != "$BIN_DIR" ]; then
		BIN_DIR=$HOME/${BIN_DIR#~/}
	fi
	ROOT=$(absolute "$ROOT")
	BIN_DIR=$(absolute "$BIN_DIR")
}

resolve_channel() {
	CHANNEL=${CCSIO_CHANNEL_URL:-$DEFAULT_CHANNEL}
	REMOTE=0
	case $CHANNEL in
	http://* | https://*)
		REMOTE=1
		;;
	file://*)
		CHANNEL=${CHANNEL#file://}
		;;
	esac
	while [ "${CHANNEL%/}" != "$CHANNEL" ]; do
		CHANNEL=${CHANNEL%/}
	done
	if [ "$REMOTE" = 0 ]; then
		[ -d "$CHANNEL" ] ||
			die "$E_USAGE" "the channel is neither an http(s) URL nor a directory: $CHANNEL (CCSIO_CHANNEL_URL)"
		CHANNEL=$(cd -- "$CHANNEL" && pwd)
	fi
}

check_tools() {
	local name
	for name in ssh-keygen tar awk sed grep mktemp cp mv ln rm mkdir chmod cat find cmp readlink tr uname basename dirname sleep; do
		command -v "$name" >/dev/null 2>&1 ||
			die "$E_TOOL" "$name is required by install.sh and was not found in PATH"
	done
	if command -v sha256sum >/dev/null 2>&1; then
		HASH=(sha256sum)
	elif command -v shasum >/dev/null 2>&1; then
		HASH=(shasum -a 256)
	else
		die "$E_TOOL" "no sha256 tool found: install.sh needs sha256sum or shasum -a 256 to check the artifact hashes"
	fi
	if [ "$REMOTE" = 1 ]; then
		if command -v curl >/dev/null 2>&1; then
			DL=(curl -fsSL --retry 2 --retry-delay 1 --max-time 120)
			DLMODE=curl
		elif command -v wget >/dev/null 2>&1; then
			DL=(wget -q --timeout=60 --tries=2)
			DLMODE=wget
		else
			die "$E_TOOL" "reading an http(s) channel needs curl or wget in PATH"
		fi
	fi
}

fetch() {
	# fetch <name on the channel> <dest> -> 0 when the channel served it, 1 when it did not
	local name=$1 dest=$2
	if [ "$REMOTE" = 1 ]; then
		case $DLMODE in
		curl) "${DL[@]}" --output "$dest" --url "$CHANNEL/$name" || return 1 ;;
		wget) "${DL[@]}" -O "$dest" "$CHANNEL/$name" || return 1 ;;
		esac
		return 0
	fi
	[ -f "$CHANNEL/$name" ] || return 1
	cp -- "$CHANNEL/$name" "$dest" || return 1
}

hash_file() {
	local line
	line=$("${HASH[@]}" -- "$1") || return 1
	printf '%s\n' "${line%%[[:space:]]*}"
}

# ---------------------------------------------------------------------------
# the trust list, and the signature over the manifest
# ---------------------------------------------------------------------------

script_self() {
	# script_self — this file, with symlinks followed, so an installer read out of a
	# checkout finds that checkout instead of the caller's working directory.
	local p=${BASH_SOURCE[0]:-} link guard=0
	[ -n "$p" ] || return 1
	case $p in
	/*) ;;
	*) p=$PWD/${p#./} ;;
	esac
	while [ -L "$p" ] && [ "$guard" -lt 40 ]; do
		link=$(readlink -- "$p") || break
		case $link in
		/*) p=$link ;;
		*) p=$(dirname -- "$p")/$link ;;
		esac
		guard=$((guard + 1))
	done
	printf '%s\n' "$p"
}

source_tree_anchor() {
	# source_tree_anchor — the release trust list of the source tree this copy of
	# install.sh was read from, printed as an absolute path, or nothing when there is no
	# such list or it is empty. That file is the one compiled into the ccsio binary
	# (internal/release/allowed_signers, S6), so an installer run from a checkout and a
	# binary built from that checkout decide with the same key, and neither of them ever
	# decides with the list the channel serves. A machine with no release key cut yet gets
	# nothing here, which is the fail-closed answer.
	local self anchor
	self=$(script_self) || return 0
	anchor=$(dirname -- "$self")/../internal/release/allowed_signers
	[ -f "$anchor" ] || return 0
	[ -s "$anchor" ] || return 0
	printf '%s\n' "$anchor"
}

trust_region_lines() {
	# trust_region_lines <the text between the markers of this copy of install.sh> — the
	# publisher's lines, markers dropped. It returns 1 when the markers are not there once
	# each and in order, which means this file was edited rather than published, and an
	# edited region is not an anchor.
	printf '%s\n' "$1" | awk -v mark="$TRUST_MARK" '
		index($0, mark "begin") { begins++; inside = 1; next }
		index($0, mark "end") { ends++; inside = 0; next }
		inside { print }
		END { exit !(begins == 1 && ends == 1) }
	'
}

trust_keys() {
	# trust_keys <file> — the keys of a trust list on stderr-clean stdout: comments and
	# blank lines out, trailing blanks trimmed. Used to tell an empty region from a filled
	# one, and to compare two lists that differ only in layout.
	sed -e 's/[[:space:]]*$//' -e '/^[[:space:]]*#/d' -e '/^[[:space:]]*$/d' "$1"
}

load_signers() {
	# The list ssh-keygen verifies against, and where it came from. S11 is the whole point
	# of this function: the answer is never the channel's. The channel still publishes
	# allowed_signers, and this reads it, compares it, and says out loud when it disagrees
	# with the list it carries.
	SIGNERS=$WORK/signers
	local pinned=${CCSIO_ALLOWED_SIGNERS:-}
	local source='' marked keys tree served
	local cmp_a=$WORK/cmp_embedded cmp_b=$WORK/cmp_channel

	if [ -n "$pinned" ]; then
		[ -f "$pinned" ] ||
			die "$E_NO_SIGNERS" "CCSIO_ALLOWED_SIGNERS points at $pinned, which is not a readable file: refusing to fall back to guessing"
		cp -- "$pinned" "$SIGNERS" ||
			die "$E_NO_SIGNERS" "CCSIO_ALLOWED_SIGNERS points at $pinned, which cannot be read"
		[ -n "$(trust_keys "$SIGNERS")" ] ||
			die "$E_NO_SIGNERS" "CCSIO_ALLOWED_SIGNERS points at $pinned, which names no key: an empty anchor is the fail-closed answer, not a permissive one"
		source="$pinned, pinned by CCSIO_ALLOWED_SIGNERS, which outranks the list embedded in this installer and the channel's"
	else
		if ! marked=$(trust_region_lines "$EMBEDDED_TRUST_LIST"); then
			die "$E_NO_SIGNERS" "the marked trust region of this copy of install.sh is malformed or repeated, so the file was edited rather than published: refusing to read an anchor out of it, and refusing to guess one"
		fi
		printf '%s\n' "$marked" >"$SIGNERS"
		keys=$(trust_keys "$SIGNERS")
		if [ -n "$keys" ]; then
			source="the release keys embedded in this install.sh by scripts/publish-channel.sh, not the channel's"
		else
			# The committed installer: an empty region on purpose. The checkout's own anchor is
			# the only other answer, and a tree without one verifies nothing.
			tree=$(source_tree_anchor)
			if [ -z "$tree" ]; then
				die "$E_NO_SIGNERS" "this copy of install.sh carries no embedded trust list, so it verifies no channel and installs nothing: the committed scripts/install.sh keeps that region empty on purpose, and the anchor is not taken from the channel being checked. Run the install.sh the channel serves, or set CCSIO_ALLOWED_SIGNERS=<file> to your own copy of the release trust list"
			fi
			cp -- "$tree" "$SIGNERS" ||
				die "$E_NO_SIGNERS" "$tree cannot be read, and this copy of install.sh carries no embedded trust list either: refusing to guess an anchor"
			source="$tree, this source checkout's own release anchor (the file the ccsio binary is built with); this install.sh has no embedded trust list because no publisher wrote one into it"
		fi
	fi

	# The channel's copy: published for a person to read, never believed by this script.
	served=$WORK/channel_signers
	fetch allowed_signers "$served" ||
		die "$E_NO_SIGNERS" "the channel has no allowed_signers: $CHANNEL does not publish the complete channel S1 names, and this installer reads that file to compare it with its own anchor (it never verifies with it)"
	trust_keys "$SIGNERS" >"$cmp_a"
	trust_keys "$served" >"$cmp_b"
	say "trust list: $source"
	if cmp -s "$cmp_a" "$cmp_b"; then
		say "channel's allowed_signers: the same keys, as published"
	else
		say "note: the channel's allowed_signers is not the trust list this installer decides with; it is published to be read and not believed, and verifying continues with the list named above"
	fi

	# The trust list has to name our principal and authorize our namespace. ssh-keygen
	# rejects either mismatch, but only this reading can say which one it was, and S2 asks
	# the installer to say why it stopped.
	local verdict
	verdict=$(
		awk -v principal="$PRINCIPAL" -v ns="$NAMESPACE" '
			/^[[:space:]]*#/ { next }
			/^[[:space:]]*$/ { next }
			{
				nsp = ""
				for (i = 2; i <= NF; i++) if ($i ~ /^namespaces=/) nsp = $i
				if ($1 == principal || $1 == "*") {
					saw = 1
					sub(/^namespaces=/, "", nsp)
					gsub(/"/, "", nsp)
					n = split(nsp, list, ",")
					for (k = 1; k <= n; k++) if (list[k] == ns) authorized = 1
				}
			}
			END {
				if (!saw) print "no-principal"
				else if (!authorized) print "no-namespace"
				else print "ok"
			}
		' "$SIGNERS"
	)
	case $verdict in
	ok) ;;
	no-principal)
		die "$E_PRINCIPAL" "the trust list this installer decides with lists no key for principal $PRINCIPAL: this is not the ccsio release channel"
		;;
	no-namespace)
		die "$E_NAMESPACE" "the trust list this installer decides with does not authorize the $NAMESPACE namespace for $PRINCIPAL: a signature in another namespace is not a release signature"
		;;
	*)
		die "$E_MANIFEST" "the trust list this installer decides with could not be read as one"
		;;
	esac
}

verify_signature() {
	# verify_signature <name on the channel> <manifest file> <signature file>
	local name=$1 man=$2 sig=$3 out reason fp
	[ -f "$sig" ] ||
		die "$E_UNSIGNED" "$name is not signed: the channel serves no $name.sig, and an unsigned manifest is only a request to install whatever it points at"

	if out=$(ssh-keygen -Y verify -f "$SIGNERS" -I "$PRINCIPAL" -n "$NAMESPACE" -s "$sig" <"$man" 2>&1); then
		return 0
	fi

	# Which link broke? ssh-keygen checks the key and the payload together, so ask it the
	# one question it answers separately: which key made this signature. find-principals
	# does not look at the payload, so a key that matches while the signature fails means
	# the bytes moved after signing.
	reason=$(printf '%s\n' "$out" | sed -n '1p')
	case $reason in
	*"namespace does not match"*)
		die "$E_NAMESPACE" "$name was signed in a namespace other than $NAMESPACE: $reason"
		;;
	esac
	fp=$(ssh-keygen -Y find-principals -f "$SIGNERS" -s "$sig" <"$man" 2>/dev/null) || fp=""
	if [ -z "$fp" ]; then
		die "$E_KEY" "$name was signed by a key the trust list this installer carries does not name, so it is not trusted (it verifies $PRINCIPAL in the $NAMESPACE namespace, and never with the list the channel serves)"
	fi
	die "$E_ALTERED" "the signature does not cover $name: these bytes changed after the release was signed ($reason)"
}

# ---------------------------------------------------------------------------
# the manifest
# ---------------------------------------------------------------------------

# The manifest is fetched before the trust list and trusted only afterwards: a mirror that
# is down has to be reported as a channel that served nothing, not as a channel with no
# signers, and nothing read here is used until check_manifest says it is signed.
get_manifest() {
	# get_manifest <name on the channel> -> 0 when the channel served it
	MANIFEST=$WORK/$1
	fetch "$1" "$MANIFEST" || return 1
	SIG_FILE=$WORK/$1.sig
	fetch "$1.sig" "$SIG_FILE" || SIG_FILE=$WORK/$1.absent.sig
	return 0
}

check_manifest() {
	verify_signature "$1" "$MANIFEST" "$SIG_FILE"
}

manifest_version() {
	awk '
		function qstr(rec, key,   re, s, e) {
			re = "\"" key "\"[ \t]*:[ \t]*\""
			if (!match(rec, re)) return ""
			s = RSTART + RLENGTH
			e = index(substr(rec, s), "\"")
			if (e == 0) return ""
			return substr(rec, s, e - 1)
		}
		BEGIN { RS = "\0" }
		{
			head = $0
			i = index(head, "\"artifacts\"")
			if (i > 0) head = substr(head, 1, i - 1)
			v = qstr(head, "version")
			if (v != "") print v
		}
	' "$MANIFEST"
}

manifest_versions() {
	awk '
		BEGIN { RS = "\0" }
		{
			i = index($0, "\"versions\"")
			if (!i) next
			t = substr($0, i)
			b = index(t, "[")
			e = index(t, "]")
			if (!b || !e || e < b) next
			body = substr(t, b + 1, e - b - 1)
			while (match(body, /"[^"]*"/)) {
				print substr(body, RSTART + 1, RLENGTH - 2)
				body = substr(body, RSTART + RLENGTH)
			}
		}
	' "$MANIFEST"
}

# The release document is signed as a whole, so these bytes are exactly what the publisher
# wrote; how they are laid out is theirs to choose. This reads the document, one
# os/arch/file/sha256 line per artifact, and does not care about line breaks.
manifest_artifacts() {
	awk '
		function qstr(rec, key,   re, s, e) {
			re = "\"" key "\"[ \t]*:[ \t]*\""
			if (!match(rec, re)) return ""
			s = RSTART + RLENGTH
			e = index(substr(rec, s), "\"")
			if (e == 0) return ""
			return substr(rec, s, e - 1)
		}
		BEGIN { RS = "\0" }
		{
			i = index($0, "\"artifacts\"")
			if (!i) next
			t = substr($0, i)
			b = index(t, "[")
			e = index(t, "]")
			if (!b || !e || e < b) next
			body = substr(t, b + 1, e - b - 1)
			n = split(body, parts, "}")
			for (k = 1; k <= n; k++) {
				os = qstr(parts[k], "os")
				arch = qstr(parts[k], "arch")
				file = qstr(parts[k], "file")
				sha = qstr(parts[k], "sha256")
				if (os != "" && arch != "" && file != "" && sha != "")
					print os "\t" arch "\t" file "\t" sha
			}
		}
	' "$MANIFEST"
}

detect_platform() {
	local sys machine
	sys=$(uname -s)
	machine=$(uname -m)
	case $sys in
	Linux) OS=linux ;;
	Darwin) OS=darwin ;;
	*) OS=$(printf '%s' "$sys" | tr '[:upper:]' '[:lower:]') ;;
	esac
	case $machine in
	x86_64 | amd64) ARCH=amd64 ;;
	aarch64 | arm64) ARCH=arm64 ;;
	*) ARCH=$(printf '%s' "$machine" | tr '[:upper:]' '[:lower:]') ;;
	esac
}

# ---------------------------------------------------------------------------
# install
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# removing an installation (S13, E13, Log L13)
# ---------------------------------------------------------------------------

real_dir() {
	# real_dir <path> — a directory this script is allowed to look inside: it exists and it is
	# NOT a symlink. Three independent verifications of E13 found the same defect three times,
	# once per directory this installer creates (versions/, then tmp/, then bin/): a symlink
	# wearing the name of something ours is somebody else's, and rm -rf through it empties a
	# tree outside the root. Every "may I look inside" question goes through here, so the rule
	# is one line instead of three chances to forget it.
	[ -d "$1" ] && [ ! -L "$1" ]
}

launcher_is_ours() {
	# launcher_is_ours <path> — the launcher this script writes is a REGULAR file carrying
	# its own name in a comment. A symlink, or a file without that line, is somebody else's:
	# removal gets the same treatment as installation, and names what it will not delete.
	local path=$1
	if ! real_dir "$ROOT/bin"; then
		return 1
	fi
	if [ -L "$path" ] || [ ! -f "$path" ]; then
		return 1
	fi
	grep -q 'written once by install.sh' "$path" 2>/dev/null
}

shim_into_root() {
	# shim_into_root — <bin-dir>/$PROGRAM is a symlink whose target resolves inside <root>.
	# The comparison is physical and only physical: a target spelled through the root and
	# back out of it ("<root>/../elsewhere/ccsio") starts with the root as a STRING, so a
	# prefix test on the string deletes somebody else's file, which is how the verifier of
	# E13 broke the first version of this function. A target that cannot be read plainly, or
	# cannot be resolved, proves nothing, and an unproven name is left alone: that is the
	# only direction this function is allowed to be wrong in.
	local shim=$BIN_DIR/$PROGRAM target canon_target canon_root
	if [ ! -L "$shim" ]; then
		return 1
	fi
	target=$(readlink -- "$shim") || return 1
	case $target in
	/*) ;;
	*) target=$(dirname -- "$shim")/$target ;;
	esac
	case $target in
	*/../* | */.. | */./* | */. ) return 1 ;;
	esac
	# An empty canonical root would turn the pattern below into "/*" and match every
	# absolute target, so it is refused before it is used: a containment test that cannot be
	# made is not evidence of containment. canon_dir cannot return empty today (it falls back
	# to absolute), so this is the fail-closed floor rather than a live path — the cost of
	# being wrong here is deleting somebody else's name on PATH.
	canon_root=$(canon_dir "$ROOT")
	if [ -z "$canon_root" ]; then
		return 1
	fi
	canon_target=$(canon_dir "$(dirname -- "$target")")/$(basename -- "$target")
	case $canon_target in
	"$canon_root"/*) return 0 ;;
	esac
	return 1
}

dir_empty() {
	# dir_empty <dir> — true when <dir> holds no entries at all, hidden ones included.
	# Globs rather than ls or find: a name with a space or a newline in it still answers the
	# question, and this script is not allowed to add a tool to answer it.
	local p
	if [ ! -d "$1" ]; then
		return 1
	fi
	for p in "$1"/* "$1"/.[!.]* "$1"/..?*; do
		if [ -e "$p" ] || [ -L "$p" ]; then
			return 1
		fi
	done
	return 0
}

looks_like_our_root() {
	# looks_like_our_root — <root> holds something this installer demonstrably WROTE, judged
	# on content and never on a name. "It is called ~/.ccsio" is not evidence, and neither is
	# a directory called versions: the verifier of E13 destroyed a foreign directory that held
	# nothing but an empty versions/ and a file called current. What counts is our launcher
	# carrying its own mark, or a real version directory holding a regular $PROGRAM. A bare
	# versions/, a lone current and a tmp/run.* shape prove nothing about who put them there.
	local ver
	if launcher_is_ours "$ROOT/bin/$PROGRAM"; then
		return 0
	fi
	if ! real_dir "$ROOT/versions"; then
		return 1
	fi
	for ver in "$ROOT"/versions/*; do
		if [ -d "$ver" ] && [ ! -L "$ver" ] && [ -f "$ver/$PROGRAM" ] && [ ! -L "$ver/$PROGRAM" ]; then
			return 0
		fi
	done
	return 1
}

remove_entry() {
	# remove_entry <path> — removes one path this script proved it wrote. Its exit status is
	# read by the caller, which reports the path as a leftover: --uninstall documents 0, 2, 19
	# and 20, and "rm: Permission denied" is not one of them. Every removal in this file goes
	# through here for that reason, including the final one.
	rm -rf -- "$1" 2>/dev/null
}

uninstall() {
	# uninstall — S13. Removes the installation and nothing else: what it deletes is what it
	# can prove this installer wrote, which after two rounds of independent verification means
	# CONTENT (our launcher's mark, a version directory holding a regular binary) and never a
	# name, a directory, or a shape that merely looks like ours. It runs before the channel is
	# resolved and before the tools are checked: undoing an install has nothing left to verify,
	# so a dead channel and a machine without OpenSSH cannot refuse it.
	local shim=$BIN_DIR/$PROGRAM
	local launcher=$ROOT/bin/$PROGRAM
	local pointer=$ROOT/current
	local left="" entries="" entry ver run inner

	if [ ! -e "$ROOT" ] && [ ! -L "$ROOT" ]; then
		if shim_into_root; then
			if remove_entry "$shim"; then
				say "removed $shim: the installation it pointed at was already gone"
			else
				die "$E_LEFTOVER" "there is no installation under $ROOT, but $shim could not be removed. It was left where it was."
			fi
		elif [ -e "$shim" ] || [ -L "$shim" ]; then
			say "left alone: $shim is not a symlink into $ROOT, so it is not this installation's to delete"
		fi
		say "nothing to remove: there is no installation under $ROOT"
		return 0
	fi

	if ! looks_like_our_root; then
		die "$E_NOTROOT" "--uninstall $ROOT is not a ccsio installation: it holds no launcher this installer wrote and no version directory holding the $PROGRAM it wrote, so nothing in it is provably ours. Nothing was deleted."
	fi

	# The name goes first: a half-removed tree whose name is still on PATH is exactly the
	# state that makes the next install fail with 18 for a reason nobody can see. When
	# --bin-dir IS <root>/bin the name and the launcher are the same file, so it is handled
	# once, below, as the launcher it is.
	if [ "$shim" = "$launcher" ]; then
		:
	elif shim_into_root; then
		if remove_entry "$shim"; then
			say "removed $shim"
		else
			left="$left $shim"
		fi
	elif [ -e "$shim" ] || [ -L "$shim" ]; then
		say "left alone: $shim does not point into $ROOT, so it is not this installation's to delete"
	fi

	# A version directory is ours only as a real directory holding a regular $PROGRAM. It is
	# then emptied of that one file and removed only if nothing else was in it: rm -rf on a
	# version directory would take a file somebody put there with it, and following a
	# versions/ symlink would empty a directory outside the root altogether.
	if [ -L "$ROOT/versions" ] || { [ -e "$ROOT/versions" ] && ! real_dir "$ROOT/versions"; }; then
		left="$left $ROOT/versions"
	elif real_dir "$ROOT/versions"; then
		for ver in "$ROOT/versions"/* "$ROOT/versions"/.[!.]* "$ROOT/versions"/..?*; do
			if [ ! -e "$ver" ] && [ ! -L "$ver" ]; then
				continue
			fi
			if [ ! -d "$ver" ] || [ -L "$ver" ]; then
				left="$left $ver"
				continue
			fi
			if [ ! -f "$ver/$PROGRAM" ] || [ -L "$ver/$PROGRAM" ]; then
				left="$left $ver"
				continue
			fi
			if ! remove_entry "$ver/$PROGRAM"; then
				left="$left $ver"
				continue
			fi
			if dir_empty "$ver"; then
				if remove_entry "$ver"; then
					say "removed $ver"
				else
					left="$left $ver"
				fi
			else
				left="$left $ver"
			fi
		done
	fi

	# bin/ is ours only as a real directory: a bin/ symlink is the third appearance of the
	# same defect (after versions/ and tmp/), and this time it deleted a launcher that lived
	# in somebody else's tree. The directory is named and everything inside it is untouched.
	if [ -L "$ROOT/bin" ] || { [ -e "$ROOT/bin" ] && ! real_dir "$ROOT/bin"; }; then
		left="$left $ROOT/bin"
	elif real_dir "$ROOT/bin"; then
		if [ -e "$launcher" ] || [ -L "$launcher" ]; then
			if launcher_is_ours "$launcher"; then
				if remove_entry "$launcher"; then
					say "removed $launcher"
				else
					left="$left $launcher"
				fi
			else
				left="$left $launcher"
			fi
		fi
	fi

	# The pointer is ours as the regular file this script writes: a symlink or a directory
	# wearing that name is somebody else's, and it is named rather than deleted.
	if [ -e "$pointer" ] || [ -L "$pointer" ]; then
		if [ -f "$pointer" ] && [ ! -L "$pointer" ]; then
			if remove_entry "$pointer"; then
				say "removed $pointer"
			else
				left="$left $pointer"
			fi
		else
			left="$left $pointer"
		fi
	fi

	# The scratch is ours only inside a tmp/ that is a real directory: following a tmp/
	# symlink with rm -rf is the same defect the versions loop refuses, and the verifier of
	# E13 emptied a foreign tree through exactly that link.
	if [ -L "$ROOT/tmp" ] || { [ -e "$ROOT/tmp" ] && ! real_dir "$ROOT/tmp"; }; then
		left="$left $ROOT/tmp"
	elif real_dir "$ROOT/tmp"; then
		for run in "$ROOT"/tmp/run.*; do
			if [ -e "$run" ] || [ -L "$run" ]; then
				if ! remove_entry "$run"; then
					left="$left $run"
				fi
			fi
		done
	fi
	# set_current leaves <root>/.current.<pid> only if it died between the write and the
	# rename, so the suffix this script owns is a number. Anything else wearing that prefix
	# is a file somebody keeps and is named, not swept: a user's `.current.backup` was
	# deleted by the version that trusted the prefix alone.
	for run in "$ROOT"/.current.*; do
		if [ ! -e "$run" ] && [ ! -L "$run" ]; then
			continue
		fi
		case ${run##*.} in
		'' | *[!0-9]*)
			left="$left $run"
			;;
		*)
			if ! remove_entry "$run"; then
				left="$left $run"
			fi
			;;
		esac
	done

	# What is left inside bin/ and tmp/ is named, not assumed away: removing the root is only
	# safe once nothing foreign is still standing in it, and "the scaffold is empty by now" is
	# exactly the assumption a deletion is allowed to be wrong about once. versions/ and the
	# pointer are scanned by their own branches above, which report each survivor once.
	for entry in "$ROOT/bin" "$ROOT/tmp"; do
		if ! real_dir "$entry"; then
			continue
		fi
		for inner in "$entry"/* "$entry"/.[!.]* "$entry"/..?*; do
			# The launcher is classified by its own branch above (ours: removed; not ours:
			# already in `left`), so it is not reported twice here. A hand-rewritten launcher
			# is exactly the shape E12 documents, and its report line read twice.
			if [ "$inner" = "$launcher" ]; then
				continue
			fi
			if [ -e "$inner" ] || [ -L "$inner" ]; then
				left="$left $inner"
			fi
		done
	done
	for entry in "$ROOT"/* "$ROOT"/.[!.]* "$ROOT"/..?*; do
		if [ ! -e "$entry" ] && [ ! -L "$entry" ]; then
			continue
		fi
		# Each of these four is classified by its own branch above: removed when it was ours,
		# named in `left` when it was not (including a FILE wearing one of these names, which
		# is somebody else's and used to be deleted without ever being named). Skipped here so
		# nothing is reported twice.
		case $entry in
		"$ROOT/bin" | "$ROOT/tmp" | "$ROOT/versions" | "$ROOT/current") continue ;;
		"$ROOT"/.current.*) continue ;;
		esac
		entries="$entries $entry"
	done
	if [ -n "$left" ] || [ -n "$entries" ]; then
		die "$E_LEFTOVER" "removed what this installer wrote, but $ROOT still holds what it did not write:$left$entries. Those files were left alone."
	fi
	if [ -L "$ROOT" ]; then
		say "note: $ROOT is a symlink; this removes the link and everything this installer wrote in the directory it points at, leaving that directory's empty folders behind"
	fi
	if ! remove_entry "$ROOT"; then
		die "$E_LEFTOVER" "removed everything this installer wrote inside $ROOT, but the root itself could not be deleted (rm refuses some paths, '.' and '/' among them). Nothing else was touched."
	fi

	say "removed $ROOT"
	say "not removed, because this installer never wrote it: your ccsio configuration"
	say "  ~/.config/ccsio holds the stored key and region, and each harness's models.json holds a ccsio provider"
	say "  'ccsio setup' wrote those, and this script does not know where each harness reads"
	return 0
}

main() {
	parse_args "$@"
	resolve_dirs
	if [ "$OPT_UNINSTALL" = 1 ]; then
		uninstall
		return 0
	fi
	resolve_channel
	check_tools

	mkdir -p "$ROOT"
	mkdir -p "$ROOT/tmp"
	chmod 700 "$ROOT/tmp"
	WORK=$(mktemp -d "$ROOT/tmp/run.XXXXXX")

	get_manifest manifest.json ||
		die "$E_CHANNEL" "cannot read manifest.json from the channel ($CHANNEL): without the release manifest there is nothing verified to install"
	load_signers
	check_manifest manifest.json
	VERSION=$(manifest_version)
	[ -n "$VERSION" ] ||
		die "$E_MANIFEST" "manifest.json declares no version: it is not a ccsio release manifest"
	valid_version "$VERSION" ||
		die "$E_MANIFEST" "manifest.json declares a version this installer cannot name: $VERSION"

	if [ -n "$OPT_VERSION" ] && [ "$OPT_VERSION" != "$VERSION" ]; then
		local wanted=manifest-"$OPT_VERSION".json
		get_manifest "$wanted" ||
			die "$E_VERSION" "the channel does not offer version $OPT_VERSION: it has no $wanted, and it offers $(printf '%s' "$(manifest_versions | tr '\n' ' ')" | sed 's/[[:space:]]*$//')"
		check_manifest "$wanted"
		local declares
		declares=$(manifest_version)
		[ "$declares" = "$OPT_VERSION" ] ||
			die "$E_VERSION" "$wanted is not a manifest for version $OPT_VERSION: it declares $declares"
		VERSION=$OPT_VERSION
	fi

	detect_platform

	if [ "$OPT_LIST" = 1 ]; then
		list_channel
		exit 0
	fi
	pick_artifact
}

pick_artifact() {
	local artifacts=$WORK/artifacts.tsv
	manifest_artifacts >"$artifacts"
	[ -s "$artifacts" ] ||
		die "$E_MANIFEST" "manifest.json declares no artifacts for any platform, so there is nothing this installer could verify"

	local file want
	file=$(awk -F'\t' -v o="$OS" -v a="$ARCH" '$1 == o && $2 == a { print $3; exit }' "$artifacts")
	if [ -z "$file" ]; then
		die "$E_PLATFORM" "no artifact for $OS/$ARCH on this channel: it offers $(awk -F'\t' '{ printf "%s/%s ", $1, $2 }' "$artifacts" | sed 's/[[:space:]]*$//')"
	fi
	want=$(awk -F'\t' -v o="$OS" -v a="$ARCH" '$1 == o && $2 == a { print $4; exit }' "$artifacts" | tr '[:upper:]' '[:lower:]')

	case $file in
	/* | .* | -* | */ | *..*)
		die "$E_ARTIFACT" "artifact name is not fetchable as a file inside the channel: $file"
		;;
	esac
	# A relative path is allowed (a channel may keep one directory per version, which is
	# the other shape S1 names); the name that reaches the tool is still a ccsio tarball.
	case ${file##*/} in
	"$PROGRAM"-*.tar.gz) ;;
	*) die "$E_ARTIFACT" "artifact name is not a ccsio release tarball: $file" ;;
	esac
	case $want in
	*[!0-9a-f]*) die "$E_MANIFEST" "manifest.json declares a sha256 that is not hexadecimal for $file" ;;
	esac
	[ "${#want}" -eq 64 ] ||
		die "$E_MANIFEST" "manifest.json declares a sha256 that is not 64 hex digits for $file"

	say "verified: the manifest signature in the $NAMESPACE namespace, and $VERSION for $OS/$ARCH"

	local tarball=$WORK/artifact.tar.gz
	fetch "$file" "$tarball" ||
		die "$E_CHANNEL" "cannot read $file from the channel ($CHANNEL), which the verified manifest names for $OS/$ARCH"

	local got
	got=$(hash_file "$tarball")
	[ "$got" = "$want" ] ||
		die "$E_SHA" "sha256 mismatch for $file: the verified manifest declares $want, what was downloaded hashes as $got"

	# Refuse an archive that would write outside its own directory before handing it to
	# tar. (GNU tar refuses them too; the message here is the one that says who refused.)
	local members
	if ! members=$(tar -tzf "$tarball" 2>&1); then
		die "$E_ARTIFACT" "$file is not a readable .tar.gz: $(printf '%s\n' "$members" | sed -n '1p')"
	fi
	if printf '%s\n' "$members" | grep -Eq '(^|/)\.\.(/|$)|^/'; then
		die "$E_ARTIFACT" "$file is refused: the archive contains an unsafe path, one that is absolute or leaves its own directory"
	fi

	local extract=$WORK/extract
	mkdir -p "$extract"
	chmod 700 "$extract"
	tar -xzf "$tarball" -C "$extract" ||
		die "$E_ARTIFACT" "$file could not be extracted"

	local found count binary
	found=$(find "$extract" -type f -name "$PROGRAM")
	count=$(printf '%s\n' "$found" | grep -c . || true)
	if [ "$count" != 1 ]; then
		die "$E_ARTIFACT" "$file contains $count $PROGRAM binaries where a release ships exactly one"
	fi
	binary=$(printf '%s\n' "$found" | sed -n '1p')
	chmod 0755 "$binary"

	say "verified: sha256 $got for $file"

	# S14: the signature says which bytes the channel published, and the sha256 says these
	# are those bytes. Neither says the build is the version its own number claims, which is
	# a question only the build can answer: ask it here, before a byte moves, so a refusal
	# still writes nothing. The answer counts only if the run succeeded and the version is a
	# token in it: an error message may mention the version in a path, and "0.2.01" is not
	# "0.2.0".
	local said status=0
	if ! answers_this_version "$binary"; then
		die "$E_REPORTS" "the $PROGRAM in $file does not report $VERSION: it answered \"$SAID\" and exited $SAID_STATUS, so this is not the build the verified manifest declares (exit 21: nothing was installed)"
	fi
	say "verified: the $PROGRAM in $file reports $VERSION when run"

	install_version "$binary"
}

list_channel() {
	local offered
	offered=$(manifest_versions | grep -v "^$VERSION\$" || true)
	printf 'ccsio %s, from %s, signature verified in the %s namespace\n' "$VERSION" "$CHANNEL" "$NAMESPACE"
	if [ -n "$offered" ]; then
		printf 'also on this channel: %s\n' "$(printf '%s' "$offered" | tr '\n' ' ' | sed 's/[[:space:]]*$//')"
	fi
	printf 'os\tarch\tfile\tsha256\n'
	manifest_artifacts
}

# ---------------------------------------------------------------------------
# the name on PATH (S12)
# ---------------------------------------------------------------------------

path_entries() {
	# path_entries — one line per directory the caller's PATH names, in order, keeping an
	# empty entry (which means the current directory). Split by hand rather than with
	# `for dir in $PATH`, which would glob-match an entry holding a * .
	local rest=${PATH:-} dir
	while :; do
		dir=${rest%%:*}
		printf '%s\n' "$dir"
		case $rest in
		*:*) rest=${rest#*:} ;;
		*) break ;;
		esac
	done
}

canon_dir() {
	# canon_dir <dir> — an absolute spelling that survives symlinks in the path (/tmp that
	# is really /private/tmp), printed from a subshell because the installer's own working
	# directory is none of its business. Physical, with pwd -P: the logical path would leave
	# a symlink standing in for its target, and then a --bin-dir spelled through a link never
	# matches the real directory the caller's PATH holds, which is the name check skipping
	# itself while the note claims the directory is off PATH.
	local d=${1:-}
	[ -n "$d" ] || d=$PWD
	if [ -d "$d" ]; then
		(
			CDPATH=
			cd -- "$d" && pwd -P
		)
	else
		absolute "$d"
	fi
}

path_dirs() {
	# path_dirs — the PATH entries canon_dir'd, so a trailing slash or a symlinked prefix
	# still recognizes the directory it is.
	path_entries | while IFS= read -r dir; do
		[ -n "$dir" ] || dir=$PWD
		while [ "$dir" != "/" ] && [ "${dir%/}" != "$dir" ]; do
			dir=${dir%/}
		done
		canon_dir "$dir"
	done
}

resolve_chain() {
	# resolve_chain <path> — the file a name reaches, following the launcher -> version
	# chain the way the launcher itself does. S12 compares files, not names.
	local p=$1 link dir base guard=0
	while [ -L "$p" ]; do
		guard=$((guard + 1))
		[ "$guard" -le 40 ] || return 1
		link=$(readlink -- "$p") || return 1
		case $link in
		/*) p=$link ;;
		*) p=$(dirname -- "$p")/$link ;;
		esac
	done
	dir=$(dirname -- "$p")
	base=$(basename -- "$p")
	printf '%s/%s\n' "$(canon_dir "$dir")" "$base"
}

first_on_path() {
	# first_on_path <name> — the first thing the caller's PATH resolves <name> to, which is
	# the file the user gets when they type it. `command -v` would also answer with a shell
	# function or an alias, and neither is something this installer can install over.
	local name=$1 dir cand
	while IFS= read -r dir; do
		cand=$dir/$name
		# The test the shell makes before running a name: executable, and not a directory.
		# A directory by that name is nobody winning it, and refusing over one would be this
		# script inventing an obstacle.
		if [ -x "$cand" ] && [ ! -d "$cand" ]; then
			printf '%s\n' "$cand"
			return 0
		fi
	done < <(path_dirs)
	return 1
}

bin_dir_on_path() {
	local want dir
	want=$(canon_dir "$BIN_DIR")
	while IFS= read -r dir; do
		if [ "$dir" = "$want" ]; then
			return 0
		fi
	done < <(path_dirs)
	return 1
}

chain_is_this_run() {
	# chain_is_this_run <where the name's chain ends> — the only two files the name may
	# reach. The version directory this run installed is the promise itself. The launcher is
	# allowed as itself and only as a regular script: it reads <root>/current when it runs,
	# and this run has just written that pointer, so it reaches this build and every later
	# one. A launcher somebody replaced with a link to another version resolves past itself
	# to a build this run did not install, and comparing the name against itself cannot see
	# that: shim and winner are the same file there, so equal chains proved nothing.
	local ours=$1 launcher=$ROOT/bin/$PROGRAM
	if [ "$ours" = "$(canon_dir "$ROOT/versions/$VERSION")/$PROGRAM" ]; then
		return 0
	fi
	if [ "$ours" = "$(canon_dir "$ROOT/bin")/$PROGRAM" ] && [ -f "$launcher" ] && [ ! -L "$launcher" ]; then
		return 0
	fi
	return 1
}

check_name_on_path() {
	# check_name_on_path — S12: installing is over when the name the user is about to type
	# is the file this run wrote. E11 came out of the rehearsal (Log L10) because nobody had
	# ever asked: the installer printed its own shim, exited 0, and `ccsio --version` still
	# answered a build nobody registered. When $BIN_DIR is not on PATH at all nothing was
	# claimed about the name, so the old note stands and the run succeeds.
	local shim=$BIN_DIR/$PROGRAM winner ours theirs
	if ! bin_dir_on_path; then
		say "note: $BIN_DIR is not on PATH, so add it to run $PROGRAM by name"
		return 0
	fi
	if ! winner=$(first_on_path "$PROGRAM"); then
		say "note: nothing named $PROGRAM resolves on PATH, not even $shim"
		return 0
	fi
	ours=$(resolve_chain "$shim") || ours=''
	if [ -n "$ours" ] && ! chain_is_this_run "$ours"; then
		not_this_build "$winner" "$shim" "$ours"
	fi
	if [ -n "$ours" ] && theirs=$(resolve_chain "$winner") && [ "$theirs" = "$ours" ]; then
		return 0
	fi
	shadowed "$winner" "$shim"
}

what_it_reports() {
	# what_it_reports <path> — the first line that file answers to --version, which is how a
	# refusal says what the user would actually run. Its exit status is not read, on purpose:
	# the question is what it prints, not whether it liked the argument. Running it is not a
	# side effect this script invented; it is what typing the name does.
	local line
	line=$(answers "$1") || true
	[ -n "$line" ] || line='(it printed nothing for --version)'
	printf '%s\n' "$line"
}

answers() {
	# answers <path> — the first line this file printed, and its exit status. S14 reads that
	# as an answer, so the status counts: a file that could not run did not answer, and an
	# error message is not a version. Stderr is merged because a refusal should say what the
	# failure said.
	#
	# The deadline is counted here instead of trusting `timeout`, which is a GNU tool macOS
	# does not ship: the probe runs on every install now, so a build that hangs on --version
	# must not be able to hold the installer on any machine (R3-01, R4-unbounded-probe). The
	# probe leaves a code file when it finishes, because `kill -0` keeps answering for a child
	# nobody has reaped yet — polling for the file is what tells "still running" from "done".
	local path=$1 out status=0 file code pid ticks=0
	file=$WORK/probe.$$.out
	code=$WORK/probe.$$.code
	rm -f "$file" "$code"
	("$path" --version >"$file" 2>&1; printf '%s\n' "$?" >"$code") &
	pid=$!
	while [ ! -f "$code" ]; do
		ticks=$((ticks + 1))
		if [ "$ticks" -ge "$PROBE_TICKS" ]; then
			kill -TERM "$pid" 2>/dev/null || true
			kill -KILL "$pid" 2>/dev/null || true
			wait "$pid" 2>/dev/null || true
			rm -f "$file" "$code"
			printf '%s\n' '(it did not answer within five seconds)'
			return 124
		fi
		sleep 0.1
	done
	wait "$pid" 2>/dev/null || true
	status=$(cat "$code")
	out=$(cat "$file" 2>/dev/null || true)
	rm -f "$file" "$code"
	printf '%s\n' "$out" | sed -n '1p'
	return "$status"
}

answers_this_version() {
	# answers_this_version <path> — S14's one question, asked in two moments: does running
	# this answer with $VERSION? It sets SAID and SAID_STATUS for the refusal that follows, so
	# pick_artifact and install_version differ in what they say, never in what counts as an
	# answer. Two copies of this sequence is how the substring bug survived in cmd/update.go
	# long enough to become E15.
	SAID=''
	SAID_STATUS=0
	SAID=$(answers "$1") || SAID_STATUS=$?
	[ "$SAID_STATUS" = 0 ] || return 1
	if [ -z "$SAID" ]; then
		SAID='(running it answered nothing)'
		return 1
	fi
	says_version "$SAID"
}

says_version() {
	# says_version <what a build printed> — is $VERSION a whole token in that answer, or only
	# a piece of a longer number? "0.2.01" and "10.2.0" both contain 0.2.0 and neither is
	# 0.2.0. The boundary is the charset valid_version allows, so a version this script will
	# write and a version it will accept in an answer cannot drift apart.
	case " $1 " in
	*[!0-9A-Za-z._+-]"$VERSION"[!0-9A-Za-z._+-]*) return 0 ;;
	esac
	return 1
}

shadowed() {
	# shadowed <the file that wins the name> <the file this run wrote> — name it, say what
	# it answers, give the one command that fixes it, and leave the other file alone: S12
	# forbids deleting or overwriting what is not ours.
	local winner=$1 shim=$2 reports
	reports=$(what_it_reports "$winner")
	say "the name on PATH belongs to somebody else, so this install did not finish:"
	say "  wins on PATH:       $winner  (it reports: $reports)"
	say "  this install wrote: $shim -> $ROOT/versions/$VERSION/$PROGRAM"
	say "  to fix it, run:      PATH=\"$BIN_DIR:\$PATH\""
	say "  then check with:     command -v $PROGRAM"
	say "  install.sh will not delete or overwrite $winner: it is not ours to touch"
	die "$E_SHADOW" "another $PROGRAM wins on PATH: $winner is not the ccsio this installer just wrote (exit 18: the files are installed, the name is not)"
}

not_this_build() {
	# not_this_build <winner> <the file this run wrote> <where the name's chain ends> — the
	# name resolves, but past our own launcher to a build this run did not install. Same exit
	# code as a foreign winner, because it is the same broken promise, and a different fix:
	# the file in question lives inside the install root, and the command that repairs it is
	# the one that removes it so the next run writes its own launcher. Nothing here deletes,
	# overwrites or "repairs" it: S12 names what it will not touch.
	local winner=$1 shim=$2 ends=$3 launcher=$ROOT/bin/$PROGRAM reports
	reports=$(what_it_reports "$winner")
	say "the name on PATH does not reach the version this run installed, so this install did not finish:"
	say "  wins on PATH:       $winner  (it reports: $reports)"
	say "  its chain ends at:  $ends"
	say "  this install wrote: $shim -> $ROOT/versions/$VERSION/$PROGRAM"
	say "  $launcher is a link to a build this run did not install, so the name runs that one"
	say "  to fix it, run:      rm -- \"$launcher\""
	say "  then re-run this installer, and check with: command -v $PROGRAM"
	say "  install.sh will not delete or overwrite $launcher: it is not ours to touch"
	die "$E_SHADOW" "$PROGRAM resolves to a build this run did not install: $ends is not the $PROGRAM this installer just wrote (exit 18: the files are installed, the name is not)"
}

name_answers_another_build() {
	# name_answers_another_build <the name this run wrote> <what it answered> <its status> —
	# S14: the files are on disk, so ask the name the user is about to type what it answers.
	# S12 compares chain shapes, and a launcher written by hand is a regular file that reaches
	# whatever somebody wrote into it, so the shape is not evidence about what runs. Same
	# exit code as a foreign winner, because it is the same broken promise, and the same
	# fix: the file lives inside the install root, and the command that repairs it is the
	# one that removes it so the next run writes its own launcher. Said of the file this run
	# wrote, not of the PATH: the check runs even when $BIN_DIR is off PATH, because the name
	# was written anyway and it is what the user gets the moment they add the directory.
	local shim=$1 said=$2 status=$3 launcher=$ROOT/bin/$PROGRAM
	say "the name this install wrote does not reach the version it installed:"
	say "  $shim answers:  $said (exit $status)"
	say "  this install wrote: $ROOT/versions/$VERSION/$PROGRAM, which reports $VERSION"
	say "  to fix it, run:      rm -- \"$launcher\""
	say "  then re-run this installer, and check with: command -v $PROGRAM"
	say "  install.sh will not delete or overwrite $launcher: it is not ours to touch"
	die "$E_SHADOW" "the name $shim does not reach the $PROGRAM this installer just installed: it answered \"$said\" and exited $status, not $VERSION (exit 18: the files are installed, the name is not)"
}

install_version() {
	# Every policy refusal happens in here before a byte moves.
	local binary=$1
	local dest=$ROOT/versions/$VERSION
	local launcher=$ROOT/bin/$PROGRAM
	local shim=$BIN_DIR/$PROGRAM
	local already=0

	if [ -e "$dest" ] || [ -L "$dest" ]; then
		if [ -f "$dest/$PROGRAM" ] && cmp -s "$dest/$PROGRAM" "$binary"; then
			already=1
			say "$PROGRAM $VERSION is already installed, and this is the same build: nothing to write"
		else
			die "$E_EXISTS" "a different build of $PROGRAM $VERSION is already installed at $dest: refusing to overwrite a version this machine already holds (the channel offers another artifact under the same number)"
		fi
	fi

	# The name on PATH is the only thing here that might belong to somebody else, so it
	# is checked while everything is still reversible.
	if [ -L "$shim" ]; then
		if [ "$(readlink "$shim")" != "$launcher" ]; then
			die "$E_SHIM" "$shim already links to $(readlink "$shim"): refusing to overwrite something that is not the ccsio launcher"
		fi
	elif [ -e "$shim" ]; then
		die "$E_SHIM" "$shim already exists and is not a ccsio launcher: refusing to overwrite it (remove it, or install with --bin-dir)"
	fi

	if [ "$already" = 0 ]; then
		mkdir -p "$dest"
		chmod 700 "$dest"
		mv -- "$binary" "$dest/$PROGRAM"
		say "installed $dest/$PROGRAM"
	fi

	set_current

	if [ -d "$launcher" ]; then
		die "$E_SHIM" "$launcher is a directory, so the ccsio launcher cannot live there"
	fi
	if [ ! -e "$launcher" ]; then
		mkdir -p "$ROOT/bin"
		write_launcher "$launcher"
		say "launcher $launcher"
	else
		say "launcher $launcher already exists and is left alone"
	fi

	mkdir -p "$BIN_DIR"
	if [ ! -e "$shim" ] && [ ! -L "$shim" ]; then
		ln -s "$launcher" "$shim"
		say "on PATH: $shim -> $launcher"
	fi

	say "$PROGRAM $VERSION is current ($ROOT/current holds the number; installed versions live in $ROOT/versions)"
	check_name_on_path

	# S14, second half: the shape of the chain was compared above; now ask the name.
	if ! answers_this_version "$shim"; then
		name_answers_another_build "$shim" "$SAID" "$SAID_STATUS"
	fi
}

set_current() {
	# The pointer is a file holding the version number, replaced by rename: writing it is
	# atomic, it never has to be re-written by an updater, and `mv` onto a symlink that
	# points at a directory would move the file *into* that directory instead.
	local cur="" tmp=$ROOT/.current.$$
	if [ -f "$ROOT/current" ]; then
		read -r cur <"$ROOT/current" || true
	fi
	if [ "$cur" = "$VERSION" ]; then
		return 0
	fi
	printf '%s\n' "$VERSION" >"$tmp"
	chmod 644 "$tmp"
	mv -f "$tmp" "$ROOT/current"
}

write_launcher() {
	local path=$1
	local tmp=$path.tmp.$$
	cat >"$tmp" <<'LAUNCHER'
#!/bin/sh
# ccsio launcher, written once by install.sh.
#
# It reads the pointer instead of a copy of it: changing the current version writes a new
# number into <root>/current, so nothing on PATH is ever rewritten and a running ccsio is
# never replaced in place. It follows its own symlink because ~/.local/bin/ccsio is that
# link, and $0 alone would point the root at ~/.local.
self=$0
case $self in
*/*) ;;
*) self=$(command -v -- "$0" 2>/dev/null || printf '%s' "$0") ;;
esac
while [ -L "$self" ]; do
	link=$(readlink "$self") || break
	case $link in
	/*) self=$link ;;
	*) self=$(dirname -- "$self")/$link ;;
	esac
done
root=$(CDPATH= cd -- "$(dirname -- "$self")/.." && pwd) || root=""
version=""
if [ -n "$root" ] && [ -f "$root/current" ]; then
	read -r version <"$root/current" || version=""
fi
if [ -z "$version" ] || [ ! -x "$root/versions/$version/ccsio" ]; then
	printf 'ccsio: no version selected under %s\n' "${root:-$self/..}" >&2
	printf 'ccsio: install one from the release channel, or write its number into current\n' >&2
	exit 1
fi
exec "$root/versions/$version/ccsio" "$@"
LAUNCHER
	chmod 0755 "$tmp"
	mv -f "$tmp" "$path"
}

main "$@"
