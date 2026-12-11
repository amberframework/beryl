# Assembly probe: calls every family that runs Beryl's ARMv8 and x86-64
# assembly macros (`*_hash_instructions.cr`, `*_cipher_instructions.cr`),
# so that every expansion of those macros reaches the generated code.
# `spec/beryl/crypto/assembly_templates_spec.cr` builds it for each
# processor and compares the assembly text in the LLVM IR with the recorded
# text. It is built, never run:
#
#     crystal-alpha build --cross-compile --target x86_64-unknown-linux-gnu \
#       --emit llvm-ir --no-debug --single-module spec/probes/assembly_templates.cr
require "../../src/beryl/crypto"

message = Bytes.new(1024) { |index| index.to_u8! }
key = Bytes.new(32) { |index| (index * 7).to_u8! }
nonce = Bytes.new(12) { |index| index.to_u8! }
extended_nonce = Bytes.new(24) { |index| index.to_u8! }
initialization_vector = Bytes.new(16) { |index| index.to_u8! }
output = Bytes.new(message.size)
tag = Bytes.new(16)

list_of_digests = [
  Beryl::Crypto::Compatibility::SHA1.digest(message),
  Beryl::Crypto::V1::SHA224.digest(message),
  Beryl::Crypto::V1::SHA256.digest(message),
  Beryl::Crypto::V1::SHA384.digest(message),
  Beryl::Crypto::V1::SHA512.digest(message),
  Beryl::Crypto::V1::SHA512_224.digest(message),
  Beryl::Crypto::V1::SHA512_256.digest(message),
]

[16, 24, 32].each do |key_bytesize|
  cipher_key = key[0, key_bytesize]
  aes_gcm = Beryl::Crypto::V1::AESGCM.new(cipher_key)
  sealed = aes_gcm.encrypt(message, nonce: nonce, associated_data: message[0, 40])
  list_of_digests << sealed
  list_of_digests << (aes_gcm.decrypt(sealed, nonce: nonce, associated_data: message[0, 40]) || Bytes.empty)

  aes_cbc = Beryl::Crypto::Compatibility::AESCBC.new(cipher_key)
  ciphertext = aes_cbc.encrypt(message, initialization_vector: initialization_vector)
  list_of_digests << ciphertext
  list_of_digests << (aes_cbc.decrypt(ciphertext, initialization_vector: initialization_vector) || Bytes.empty)
end

chacha20_poly1305 = Beryl::Crypto::V1::ChaCha20Poly1305.new(key)
sealed = chacha20_poly1305.encrypt(message, nonce: nonce, associated_data: message[0, 40])
list_of_digests << sealed
list_of_digests << (chacha20_poly1305.decrypt(sealed, nonce: nonce, associated_data: message[0, 40]) || Bytes.empty)

xchacha20_poly1305 = Beryl::Crypto::V1::XChaCha20Poly1305.new(key)
sealed = xchacha20_poly1305.encrypt(message, nonce: extended_nonce)
list_of_digests << sealed
list_of_digests << (xchacha20_poly1305.decrypt(sealed, nonce: extended_nonce) || Bytes.empty)

Beryl::Crypto::V1::ChaCha20StreamCipher.xor_keystream(key, nonce, 1_u32, message, output)
list_of_digests << output
Beryl::Crypto::V1::Poly1305OneTimeAuthenticator.authenticate(key, message, tag)
list_of_digests << tag

STDOUT.puts list_of_digests.sum(&.size)
