#!/bin/sh
# Apple silicon, 1,000,000 per class, the configurations that separate zero from repetition.
set -u
export CRYSTAL_CACHE_DIR="$PWD/.cc"
export TMPDIR="$PWD/.t"
mkdir -p "$CRYSTAL_CACHE_DIR" "$TMPDIR"
sysctl -n machdep.cpu.brand_string
specs="spec/constant_time/hmac_timing_spec.cr spec/constant_time/cipher_timing_spec.cr spec/constant_time/public_key_timing_spec.cr spec/constant_time/kem_timing_spec.cr spec/constant_time/signature_timing_spec.cr"
crystal-alpha build --release $specs scripts/investigation/response_step_experiment.cr -o experiment || exit 1
shasum -a 256 experiment
seed_a=$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')
seed_b=$(od -An -N8 -tu8 /dev/urandom | tr -d ' ')
echo "SEEDS a=$seed_a b=$seed_b"
run() { label=$1; shift; env BERYL_EXPERIMENT_LABEL=$label BERYL_SIGNATURE_CONSTANT_TIME_MEASUREMENTS=1000000 "$@" ./experiment --tag constant_time -e "measures one configuration" | grep -E "^(EXPERIMENT|DETAIL)" || echo "EXPERIMENT $label produced no result"; }
for round in 1 2 3; do
  echo "ROUND $round"
  run ZR BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random
  run AA BERYL_FIRST_CLASS=random BERYL_SECOND_CLASS=random
  run ZF BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=seed:$seed_a
  run P BERYL_FIRST_CLASS=seed:$seed_a BERYL_SECOND_CLASS=seed:$seed_b
  run FR BERYL_FIRST_CLASS=seed:$seed_a BERYL_SECOND_CLASS=random
  run ZR-tail BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=tail
done
