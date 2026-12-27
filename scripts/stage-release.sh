#!/usr/bin/env bash
set -euo pipefail

# Stages a verified release `curator-host` binary to a dedicated staging
# destination with ad-hoc codesigning (macOS) and an atomic `.sha256` receipt,
# refusing fail-closed if the destination collides with the live operator path.

RELEASE_BIN=""
OUT_PATH=""
CANONICAL_LIVE_BIN="${HOME}/.local/bin/curator-host"
LEGACY_LIVE_BIN="${HOME}/.local/bin/haligward-sanctuary"
OPT_CANONICAL_LIVE_BIN="/opt/curator/bin/curator-host"
OPT_LEGACY_LIVE_BIN="/opt/haligward/bin/haligward-sanctuary"
EXTRA_LIVE_BINS=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    --release-bin)
      RELEASE_BIN="${2:-}"
      shift 2
      ;;
    --out)
      OUT_PATH="${2:-}"
      shift 2
      ;;
    --live-bin)
      EXTRA_LIVE_BINS+=("${2:-}")
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 --release-bin <path> --out <staged-path> [--live-bin <additional-protected-path>]"
      exit 0
      ;;
    *)
      echo "ERROR: unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if [ -z "$RELEASE_BIN" ] || [ -z "$OUT_PATH" ]; then
  echo "ERROR: --release-bin and --out are required" >&2
  exit 2
fi

if [ ! -f "$RELEASE_BIN" ] || [ ! -x "$RELEASE_BIN" ]; then
  echo "ERROR: release binary missing or not executable: $RELEASE_BIN" >&2
  exit 2
fi

OUT_DIR="$(dirname "$OUT_PATH")"
mkdir -p "$OUT_DIR"

python3 - "$OUT_PATH" \
  "$CANONICAL_LIVE_BIN" "$LEGACY_LIVE_BIN" \
  "$OPT_CANONICAL_LIVE_BIN" "$OPT_LEGACY_LIVE_BIN" \
  ${EXTRA_LIVE_BINS[@]+"${EXTRA_LIVE_BINS[@]}"} <<'PY'
import os, pathlib, sys
out_p = pathlib.Path(sys.argv[1])
receipt_p = pathlib.Path(f"{sys.argv[1]}.sha256")
lock_p = out_p.parent / f".{out_p.name}.stage.lock"
publish_targets = [
    ("binary", out_p),
    ("receipt", receipt_p),
    ("lockfile", lock_p),
]
for raw_live in sys.argv[2:]:
    if not raw_live:
        continue
    live_p = pathlib.Path(raw_live)
    live_real = live_p.parent.resolve() / live_p.name if live_p.parent.exists() else live_p
    for kind, target_p in publish_targets:
        target_real = target_p.parent.resolve() / target_p.name
        if target_real == live_real:
            sys.stderr.write(
                f"ERROR: staging {kind} destination must not overwrite protected path: {live_real}\n"
            )
            sys.exit(2)
        if target_p.exists() and live_p.exists():
            if os.path.samefile(target_p, live_p):
                sys.stderr.write(
                    f"ERROR: staging {kind} destination resolves to protected inode: {live_p}\n"
                )
                sys.exit(2)
PY

FILE_DESC="$(file "$RELEASE_BIN")"
case "$(uname -s):$(uname -m)" in
  Darwin:arm64)
    case "$FILE_DESC" in
      *"Mach-O 64-bit executable arm64"*) ;;
      *)
        echo "ERROR: expected Mach-O 64-bit executable arm64, got: $FILE_DESC" >&2
        exit 1
        ;;
    esac
    ;;
  *)
    case "$FILE_DESC" in
      *"64-bit"*"executable"*) ;;
      *)
        echo "ERROR: expected 64-bit executable, got: $FILE_DESC" >&2
        exit 1
        ;;
    esac
    ;;
esac

# Serialize staging per destination through final digest verification so
# concurrent stagers can never interleave binary and .sha256 receipt updates.
python3 - "$RELEASE_BIN" "$OUT_PATH" "$(uname -s)" <<'PY'
import fcntl, hashlib, os, pathlib, shutil, subprocess, sys

release_bin, out_path, os_name = sys.argv[1:4]
out_p = pathlib.Path(out_path)
receipt_p = pathlib.Path(f"{out_path}.sha256")
lock_p = out_p.parent / f".{out_p.name}.stage.lock"
pid = os.getpid()
tmp_bin = out_p.parent / f".{out_p.name}.tmp.{pid}"
tmp_sha = out_p.parent / f".{out_p.name}.sha256.tmp.{pid}"

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()

lock_fd = os.open(str(lock_p), os.O_CREAT | os.O_RDWR, 0o600)
try:
    fcntl.flock(lock_fd, fcntl.LOCK_EX)
    try:
        shutil.copy2(release_bin, tmp_bin)
        os.chmod(tmp_bin, 0o755)
        if os_name == "Darwin":
            subprocess.run(["codesign", "-s", "-", "--force", "-i", "curator-host", str(tmp_bin)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            subprocess.run(["codesign", "--verify", "--strict", "--verbose=2", str(tmp_bin)], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            dvv = subprocess.run(["codesign", "-dvv", str(tmp_bin)], check=True, capture_output=True, text=True)
            if "Identifier=curator-host" not in dvv.stderr.splitlines():
                sys.stderr.write(f"ERROR: staged binary codesign identifier mismatch:\n{dvv.stderr}\n")
                sys.exit(1)
        digest = sha256_file(tmp_bin)
        with open(tmp_sha, "w", encoding="utf-8") as fh:
            fh.write(f"{digest}  {out_p.name}\n")
        os.chmod(tmp_sha, 0o644)
        os.replace(tmp_bin, out_p)
        os.replace(tmp_sha, receipt_p)
        verified = sha256_file(out_p)
        if verified != digest:
            sys.stderr.write(f"ERROR: staged binary digest mismatch after publish: {verified} != {digest}\n")
            sys.exit(1)
        print(f"STAGED_BIN={out_path}")
        print(f"STAGED_SHA256={digest}")
        print(f"STAGED_RECEIPT={receipt_p}")
    finally:
        for p in (tmp_bin, tmp_sha):
            try:
                p.unlink()
            except FileNotFoundError:
                pass
finally:
    fcntl.flock(lock_fd, fcntl.LOCK_UN)
    os.close(lock_fd)
PY
