#!/bin/sh
# Apple silicon, 1,000,000 per class: where the zero effect sits, and keys with more zeros.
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
  run ZR-copy BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=copy
  run ZR-ntt BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=ntt
  run ZR-mul BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=mul
  run ZR-addsub BERYL_FIRST_CLASS=zero BERYL_SECOND_CLASS=random BERYL_STAGE=addsub
  run K50 BERYL_FIRST_CLASS=zeros:50:seed:$seed_a BERYL_SECOND_CLASS=seed:$seed_b
  run K90 BERYL_FIRST_CLASS=zeros:90:seed:$seed_a BERYL_SECOND_CLASS=seed:$seed_b
  run ONES BERYL_FIRST_CLASS=constant:1 BERYL_SECOND_CLASS=random
done
