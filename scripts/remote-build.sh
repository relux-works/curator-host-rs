#!/usr/bin/env bash
set -euo pipefail

# Tracked-only offloaded release builder for `Makefile` (`make RUST_TEST_REMOTE=<alias> build`).
# Stage a committed archive or the tracked working files in a private directory.

REMOTE=""
REV=""
OUT_BIN="bin/curator-host"

while [ "$#" -gt 0 ]; do
  case "$1" in
    --remote)
      REMOTE="${2:-}"
      shift 2
      ;;
    --rev)
      REV="${2:-}"
      if [[ ! "$REV" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "ERROR: --rev requires a full commit SHA" >&2
        exit 2
      fi
      shift 2
      ;;
    --out)
      OUT_BIN="${2:-}"
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 --remote <build-host-alias> [--rev <full-sha>] [--out bin/curator-host]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$REMOTE" ]; then
  echo "ERROR: --remote <build-host-alias> is required" >&2
  exit 2
fi

ROOT="$(git rev-parse --show-toplevel)"
COMMON="$(cd "$ROOT" && git rev-parse --path-format=absolute --git-common-dir)"
BASE="$(basename "$COMMON")"
if [ "$BASE" = ".git" ]; then
  REPO="$(basename "$(dirname "$COMMON")")"
else
  REPO="${BASE%.git}"
fi

TMP_LOCAL="$(mktemp -d "${TMPDIR:-/tmp}/curator-host-remote-build.XXXXXX")"
chmod 0700 "$TMP_LOCAL"
REMOTE_PARENT=""
cleanup() {
  rm -rf -- "$TMP_LOCAL"
  if [ -n "$REMOTE_PARENT" ]; then
    ssh "$REMOTE" "rm -rf -- '$REMOTE_PARENT'" >/dev/null 2>&1 || true
  fi
}
trap cleanup EXIT HUP INT TERM

FILE_LIST="$TMP_LOCAL/files.lst"
if [ -n "$REV" ]; then
  REV="$(git -C "$ROOT" rev-parse --verify "$REV^{commit}")"
  git -C "$ROOT" archive --format=tar "$REV" > "$TMP_LOCAL/source.tar"
else
  # The index also lists unstaged deletions. Skip those without adding
  # untracked neighbours or traversing submodule worktrees.
  git -C "$ROOT" ls-files -z --cached |
    while IFS= read -r -d '' file; do
      if [ -f "$ROOT/$file" ] || [ -L "$ROOT/$file" ]; then
        printf '%s\0' "$file"
      fi
    done > "$FILE_LIST"
fi

REMOTE_PARENT="$(ssh "$REMOTE" 'd=$(mktemp -d /tmp/curator-host-build.XXXXXX) && chmod 0700 "$d" && printf "%s" "$d"')"
case "$REMOTE_PARENT" in
  /tmp/curator-host-build.*|/private/tmp/curator-host-build.*) ;;
  *)
    echo "ERROR: unexpected remote staging directory: $REMOTE_PARENT" >&2
    exit 1
    ;;
esac

REMOTE_STAGE="$REMOTE_PARENT/$REPO"
REMOTE_ARTIFACT="$REMOTE_PARENT/curator-host.out"
ssh "$REMOTE" "mkdir -p '$REMOTE_STAGE'"
if [ -n "$REV" ]; then
  ssh "$REMOTE" "tar -xf - -C '$REMOTE_STAGE'" < "$TMP_LOCAL/source.tar"
else
  rsync -az --from0 --files-from="$FILE_LIST" "$ROOT/" "$REMOTE:$REMOTE_STAGE/"
fi

# Build strictly inside an invocation-private target directory under `$REMOTE_PARENT`
# (0700) so no concurrent Cargo writer on the build host can ever replace or race
# the produced binary between build and artifact capture.
REMOTE_TARGET="$REMOTE_PARENT/target"
ssh "$REMOTE" "export PATH=\"\$HOME/.cargo/bin:/opt/homebrew/opt/rustup/bin:\$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin\"; python3 - '$REMOTE_TARGET' '$REMOTE_STAGE' '$REMOTE_ARTIFACT' <<'PY'
import json, os, shutil, subprocess, sys
target_dir, stage_dir, out_artifact = sys.argv[1:4]
os.makedirs(target_dir, mode=0o700, exist_ok=True)
proc = subprocess.run(
    [
        'cargo', 'build', '--locked', '--release',
        '--target-dir', target_dir,
        '--package', 'sanctuary-cli', '--bin', 'curator-host',
        '--message-format=json-render-diagnostics',
    ],
    cwd=stage_dir,
    stdout=subprocess.PIPE,
    text=True,
    check=True,
)
built = None
for line in proc.stdout.splitlines():
    if not line.startswith('{'):
        continue
    try:
        msg = json.loads(line)
    except json.JSONDecodeError:
        continue
    if (
        msg.get('reason') == 'compiler-artifact'
        and msg.get('target', {}).get('name') == 'curator-host'
        and 'bin' in msg.get('target', {}).get('kind', [])
        and msg.get('executable')
    ):
        built = msg['executable']
if not built or not os.path.isfile(built):
    sys.stderr.write('ERROR: cargo did not report a built curator-host executable artifact\n')
    sys.exit(1)
shutil.copy2(built, out_artifact)
PY"

mkdir -p "$(dirname "$OUT_BIN")"
TMP_OUT="${OUT_BIN}.tmp.$$"
scp -q "$REMOTE:$REMOTE_ARTIFACT" "$TMP_OUT"
chmod 0755 "$TMP_OUT"
mv -f "$TMP_OUT" "$OUT_BIN"
echo "BUILT_REMOTE_BINARY=$OUT_BIN"
