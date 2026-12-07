# TEMPORARY (investigation): writes a copy of the ChaCha20 timing check
# with only its key layout changed.
#
#     ruby scripts/investigation/patch_chacha20_check.rb VARIANT
#
# VARIANT: fixed (all-zero key, every slot written once by the same copy),
# aa-twice (random keys for both classes, the first class's slots written a
# second time with fresh random bytes), aa-once (random keys, written once),
# fixed-random-key (one fixed random key, written once), zero-key-nonce-per-slot
# (the CI layout, with a fresh nonce per slot for both classes).
path = "spec/constant_time/cipher_timing_spec.cr"
source = File.read(path)
allocation = "      list_of_keys = Bytes.new(CipherTimingCheck::BATCH_SIZE * 32)\n"
fill = "        CipherTimingCheck.fill_fixed_against_random(list_of_keys, 32, list_of_classes, generator, 0_u8)\n"
abort "allocation line not found once" unless source.scan(allocation).size == 1
abort "fill line not found once" unless source.scan(fill).size == 1
replacement =
  case ARGV[0]
  when "fixed"
    "        CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, zero_key, random_source, list_of_classes, generator)\n"
  when "aa-twice"
    "        generator.random_bytes(list_of_keys)\n" \
    "        list_of_classes.each_with_index { |is_second_class, slot| generator.random_bytes(HmacTimingCheck.slot_of(list_of_keys, slot, 32)) unless is_second_class }\n"
  when "fixed-random-key"
    "        CipherTimingCheck.fill_fixed_value_against_random(list_of_keys, fixed_random_key, random_source, list_of_classes, generator)\n"
  when "zero-key-nonce-per-slot"
    "        generator.random_bytes(list_of_nonces)\n" + fill
  when "aa-once"
    "        generator.random_bytes(list_of_keys)\n"
  else
    abort "unknown variant #{ARGV[0]}"
  end
source = source.sub(allocation, allocation + "      zero_key = Bytes.new(32, 0_u8)\n      fixed_random_key = Random::Secure.random_bytes(32)\n      random_source = Bytes.new(list_of_keys.size)\n      list_of_nonces = Bytes.new(CipherTimingCheck::BATCH_SIZE * 12)\n")
call = "xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), nonce, 1_u32, message, output)"
if ARGV[0] == "zero-key-nonce-per-slot"
  abort "call line not found once" unless source.scan(call).size == 1
  source = source.sub(call, "xor_keystream(HmacTimingCheck.slot_of(list_of_keys, slot, 32), HmacTimingCheck.slot_of(list_of_nonces, slot, 12), 1_u32, message, output)")
end
source = source.sub(fill, replacement)
File.write(path, source)
