#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
LOG_FILE="$ROOT_DIR/quick_check_lether.log"

if [ -n "${MAKE_JOBS:-}" ]; then
  JOBS="$MAKE_JOBS"
elif command -v nproc >/dev/null 2>&1; then
  JOBS="$(nproc)"
else
  JOBS=4
fi

RUNS="${LETHER_RUNS:-3}"
case "$RUNS" in
  ""|*[!0-9]*)
    echo "ERROR: LETHER_RUNS must be a positive integer." >&2
    exit 1
    ;;
esac
if [ "$RUNS" -lt 1 ]; then
  echo "ERROR: LETHER_RUNS must be at least 1." >&2
  exit 1
fi

echo "[1/3] Building the LNP22-only LaZer/Lether library with $JOBS job(s)."
cd "$ROOT_DIR"
make lib -j "$JOBS"

echo "[2/3] Building the Lether standard-setting demo."
cd "$ROOT_DIR/demos/Lether"
make

echo "[3/3] Running the Lether transaction proof demo ($RUNS sequential run(s))."
: > "$LOG_FILE"

for run in $(seq 1 "$RUNS"); do
  echo "--- Run $run/$RUNS ---" | tee -a "$LOG_FILE"
  ./Lether-demo | tee -a "$LOG_FILE"
done

STATS="$(awk "
/proof: [0-9]+ bytes\. Time:/ {
  proof = \"\";
  prover = \"\";
  for (i = 1; i <= NF; i++) {
    if (\$i == \"proof:\") proof = \$(i + 1);
    if (\$i == \"Time:\") prover = \$(i + 1);
  }
  if (proof != \"\" && prover != \"\") {
    proof_sum += proof;
    prover_sum += prover;
    proof_last = proof;
    proof_count++;
  }
}
/\[OK\] Time:/ {
  verifier = \"\";
  for (i = 1; i <= NF; i++) {
    if (\$i == \"Time:\") verifier = \$(i + 1);
  }
  if (verifier != \"\") {
    verifier_sum += verifier;
    verifier_count++;
  }
}
END {
  if (proof_count == 0 || verifier_count == 0 || proof_count != verifier_count) exit 1;
  printf \"%d %.0f %d %.6f %.6f\n\", proof_count, proof_sum / proof_count, proof_last, prover_sum / proof_count, verifier_sum / verifier_count;
}
" "$LOG_FILE")" || {
  echo "ERROR: Could not parse successful proof and verifier lines in $LOG_FILE." >&2
  exit 1
}

read -r RUN_COUNT AVG_PROOF_BYTES LAST_PROOF_BYTES AVG_PROVER_TIME AVG_VERIFIER_TIME <<< "$STATS"

PROOF_KIB="$(awk -v b="$AVG_PROOF_BYTES" "BEGIN { printf \"%.2f\", b / 1024 }")"
PROOF_KB="$(awk -v b="$AVG_PROOF_BYTES" "BEGIN { printf \"%.2f\", b / 1000 }")"

cat <<EOF

Quick-check summary
-------------------
Runs: $RUN_COUNT
Average proof size: $AVG_PROOF_BYTES bytes = $PROOF_KIB KiB = $PROOF_KB KB
Last proof size: $LAST_PROOF_BYTES bytes
Average prover time: $AVG_PROVER_TIME sec
Average verifier time: $AVG_VERIFIER_TIME sec
Expected: about 51 KB for the transaction proof in the Lether row of Table 1.

The proof generation is randomized, so proof sizes can vary slightly between
runs. Timings are expected to vary across machines, CPU features, compiler
versions, and current load.
EOF
