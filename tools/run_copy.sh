#!/bin/zsh
# Runs one copy shard until a pass finishes with nothing failed. Survives network drops:
# a crashed or partial pass is simply re-run (the copy skips what is already there).
cd "${0:A:h}"
shard=$1
shift  # any further args (e.g. --src-login addr) go to the copy
while true; do
  /opt/homebrew/bin/python3.14 -I copy_proton_to_icloud.py --shard $shard "$@"
  rc=$?
  [ $rc -eq 0 ] && { echo "$(date '+%d/%m %H:%M:%S') [$shard] DONE"; break; }
  echo "$(date '+%d/%m %H:%M:%S') [$shard] pass ended rc=$rc, retry in 60s"
  sleep 60
done
