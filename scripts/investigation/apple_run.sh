#!/bin/sh
# Apple silicon measurement of the response-step check (investigation).
set -u
export CRYSTAL_CACHE_DIR="$PWD/.cc"
export TMPDIR="$PWD/.t"
mkdir -p "$CRYSTAL_CACHE_DIR" "$TMPDIR"
sysctl -n machdep.cpu.brand_string
specs="spec/constant_time/hmac_timing_spec.cr spec/constant_time/cipher_timing_spec.cr spec/constant_time/public_key_timing_spec.cr spec/constant_time/kem_timing_spec.cr spec/constant_time/signature_timing_spec.cr"
crystal-alpha build --release $specs -o stock || exit 1
crystal-alpha build --release $specs scripts/investigation/response_step_experiment.cr -o experiment || exit 1
shasum -a 256 stock experiment
QUICK=${QUICK:-0}
if [ "$QUICK" = 1 ]; then big=20000; rounds="1"; else big=200000; rounds="1 2 3"; fi
seed_a=$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')
seed_b=$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')
echo "SEEDS a=$seed_a b=$seed_b"
stock() { label=$1; count=$2; out=$(env BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS=$count ./stock --tag constant_time -e "computes the response z" | grep "^constant time" || true); echo "EXPERIMENT $label stage=stock per-class=$count ${out:-produced no result}"; }
run() { label=$1; shift; env BERYL_EXPERIMENT_LABEL=$label BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS=$big "$@" ./experiment --tag constant_time -e "measures one configuration" | grep -E "^(EXPERIMENT|DETAIL|ADDRESSES)" || echo "EXPERIMENT $label produced no result"; }
for round in $rounds; do
  echo "ROUND $round"
  start=$(date +%s)
  stock CI-20k 20000
  stock CI-200k $big
  run ZR BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random
  run AA BERYL_FIRST_CLASS=random BERYL_SECOND_CLASS=random
  run P BERYL_FIRST_CLASS=seed:$seed_a BERYL_SECOND_CLASS=seed:$seed_b
  run AA-fixed BERYL_FIRST_CLASS=seed:$seed_a BERYL_SECOND_CLASS=same
  run L1 BERYL_FIRST_CLASS=seed:$seed_a BERYL_SECOND_CLASS=copy
  run ZF BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=seed:$seed_a
  run ZR-copy BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=copy
  run ZR-ntt BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=ntt
  run ZR-tail BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=tail
  echo "ROUND $round took $(( $(date +%s) - start ))s"
done
