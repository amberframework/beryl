require "./libcrypto_differential_spec"

# Differential test of Beryl's SHA-3, SHAKE, ML-KEM-768 and ML-KEM-1024
# against libcrypto (OpenSSL 4.1.0).
#
#     crystal-alpha spec --release --tag differential spec/differential/libcrypto_kem_differential_spec.cr -e "kem "
#
# The names are `kem SHA3-256`, `kem SHA3-512`, `kem SHAKE128`,
# `kem SHAKE256`, `kem ML-KEM-768` and `kem ML-KEM-1024`. Each case draws
# its inputs from a generator seeded by the run seed and the case number, so
# a failing case replays alone (see `LibcryptoDifferential`). Without
# BERYL_DIFFERENTIAL_CASE_COUNT every name runs 100,000 cases.
#
# An ML-KEM case draws d, z and two messages, then checks that
#   - both libraries derive byte-identical keys from (d, z);
#   - libcrypto, encapsulating to Beryl's encapsulation key with the first
#     message as its `ikme`, gives the ciphertext and secret Beryl's
#     `encapsulate(message)` gives, and Beryl decapsulates it to that secret;
#   - Beryl, encapsulating to libcrypto's key with the second message, gives
#     a ciphertext libcrypto decapsulates to Beryl's secret;
#   - both decapsulate that ciphertext with one bit flipped to the same
#     implicit-rejection secret.
lib LibCrypto
  fun beryl_kem_evp_pkey_ctx_new_from_name = EVP_PKEY_CTX_new_from_name(library_context : Void*, name : LibC::Char*, properties : LibC::Char*) : Void*
  fun beryl_kem_evp_pkey_ctx_new_from_pkey = EVP_PKEY_CTX_new_from_pkey(library_context : Void*, key : Void*, properties : LibC::Char*) : Void*
  fun beryl_kem_evp_pkey_ctx_free = EVP_PKEY_CTX_free(context : Void*)
  fun beryl_kem_evp_pkey_ctx_set_params = EVP_PKEY_CTX_set_params(context : Void*, parameters : Void*) : LibC::Int
  fun beryl_kem_evp_pkey_keygen_init = EVP_PKEY_keygen_init(context : Void*) : LibC::Int
  fun beryl_kem_evp_pkey_generate = EVP_PKEY_generate(context : Void*, key : Void**) : LibC::Int
  fun beryl_kem_evp_pkey_free = EVP_PKEY_free(key : Void*)
  fun beryl_kem_evp_pkey_get_raw_public_key = EVP_PKEY_get_raw_public_key(key : Void*, public_key : UInt8*, bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_evp_pkey_get_raw_private_key = EVP_PKEY_get_raw_private_key(key : Void*, private_key : UInt8*, bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_evp_pkey_new_raw_public_key_ex = EVP_PKEY_new_raw_public_key_ex(library_context : Void*, name : LibC::Char*, properties : LibC::Char*, key : UInt8*, bytesize : LibC::SizeT) : Void*
  fun beryl_kem_evp_pkey_encapsulate_init = EVP_PKEY_encapsulate_init(context : Void*, parameters : Void*) : LibC::Int
  fun beryl_kem_evp_pkey_encapsulate = EVP_PKEY_encapsulate(context : Void*, wrapped_key : UInt8*, wrapped_key_bytesize : LibC::SizeT*, secret : UInt8*, secret_bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_evp_pkey_decapsulate_init = EVP_PKEY_decapsulate_init(context : Void*, parameters : Void*) : LibC::Int
  fun beryl_kem_evp_pkey_decapsulate = EVP_PKEY_decapsulate(context : Void*, secret : UInt8*, secret_bytesize : LibC::SizeT*, wrapped_key : UInt8*, wrapped_key_bytesize : LibC::SizeT) : LibC::Int
  fun beryl_kem_param_bld_new = OSSL_PARAM_BLD_new : Void*
  fun beryl_kem_param_bld_push_octet_string = OSSL_PARAM_BLD_push_octet_string(builder : Void*, key : LibC::Char*, value : Void*, bytesize : LibC::SizeT) : LibC::Int
  fun beryl_kem_param_bld_to_param = OSSL_PARAM_BLD_to_param(builder : Void*) : Void*
  fun beryl_kem_param_bld_free = OSSL_PARAM_BLD_free(builder : Void*)
  fun beryl_kem_param_free = OSSL_PARAM_free(parameters : Void*)
  fun beryl_kem_evp_md_fetch = EVP_MD_fetch(library_context : Void*, algorithm : LibC::Char*, properties : LibC::Char*) : EVP_MD
  fun beryl_kem_evp_md_free = EVP_MD_free(digest : EVP_MD)
  fun beryl_kem_evp_digest_final_xof = EVP_DigestFinalXOF(context : EVP_MD_CTX, output : UInt8*, bytesize : LibC::SizeT) : LibC::Int
end

module LibcryptoKemDifferential
  DEFAULT_CASE_COUNT    = 100_000
  LARGEST_MESSAGE       =  16_384
  LARGEST_XOF_OUTPUT    =   2_000
  LARGEST_SQUEEZE_COUNT =       6

  # The buffers handed to libcrypto are sized for the larger parameter set;
  # libcrypto reports how much of each it wrote.
  private alias LargestSet = Beryl::Crypto::V1::MLKEM1024

  def self.case_count : Int32
    ENV["BERYL_DIFFERENTIAL_CASE_COUNT"]?.try(&.to_i) || DEFAULT_CASE_COUNT
  end

  def self.check(result : LibC::Int, what : String) : Nil
    raise "libcrypto failed: #{what}" unless result == 1
  end

  def self.random_bytes(generator : Random::PCG32, bytesize : Int32) : Bytes
    bytes = Bytes.new(bytesize)
    generator.random_bytes(bytes)
    bytes
  end

  # Returns the parameter list holding one octet string, for the caller to
  # free with `LibCrypto.beryl_kem_param_free`.
  def self.octet_string_parameter(name : String, value : Bytes) : Void*
    builder = LibCrypto.beryl_kem_param_bld_new
    check(LibCrypto.beryl_kem_param_bld_push_octet_string(builder, name, value.to_unsafe.as(Void*), value.size), "push #{name}")
    parameters = LibCrypto.beryl_kem_param_bld_to_param(builder)
    LibCrypto.beryl_kem_param_bld_free(builder)
    parameters
  end

  # Returns libcrypto's key of the parameter set *algorithm_name*
  # ("ML-KEM-768" or "ML-KEM-1024") for the 64-byte seed d ‖ z.
  def self.key_from_seed(algorithm_name : String, seed : Bytes) : Void*
    context = LibCrypto.beryl_kem_evp_pkey_ctx_new_from_name(nil, algorithm_name, nil)
    parameters = octet_string_parameter("seed", seed)
    check(LibCrypto.beryl_kem_evp_pkey_keygen_init(context), "keygen init")
    check(LibCrypto.beryl_kem_evp_pkey_ctx_set_params(context, parameters), "set seed")
    key = Pointer(Void).null
    check(LibCrypto.beryl_kem_evp_pkey_generate(context, pointerof(key)), "generate")
    key
  ensure
    LibCrypto.beryl_kem_param_free(parameters) if parameters
    LibCrypto.beryl_kem_evp_pkey_ctx_free(context) if context
  end

  def self.public_key_bytes(key : Void*) : Bytes
    encoded = Bytes.new(LargestSet::ENCAPSULATION_KEY_SIZE)
    bytesize = LibC::SizeT.new(encoded.size)
    check(LibCrypto.beryl_kem_evp_pkey_get_raw_public_key(key, encoded, pointerof(bytesize)), "raw public key")
    encoded[0, bytesize]
  end

  def self.private_key_bytes(key : Void*) : Bytes
    encoded = Bytes.new(LargestSet::DECAPSULATION_KEY_SIZE)
    bytesize = LibC::SizeT.new(encoded.size)
    check(LibCrypto.beryl_kem_evp_pkey_get_raw_private_key(key, encoded, pointerof(bytesize)), "raw private key")
    encoded[0, bytesize]
  end

  # Returns libcrypto's {ciphertext, secret} for the encapsulation key
  # *encoded_key* of the parameter set *algorithm_name*, with *message* as
  # the encapsulation's ikme.
  def self.encapsulate(algorithm_name : String, encoded_key : Bytes, message : Bytes) : {Bytes, Bytes}
    key = LibCrypto.beryl_kem_evp_pkey_new_raw_public_key_ex(nil, algorithm_name, nil, encoded_key, encoded_key.size)
    raise "libcrypto refused an encapsulation key" if key.null?
    context = LibCrypto.beryl_kem_evp_pkey_ctx_new_from_pkey(nil, key, nil)
    parameters = octet_string_parameter("ikme", message)
    check(LibCrypto.beryl_kem_evp_pkey_encapsulate_init(context, parameters), "encapsulate init")
    ciphertext = Bytes.new(LargestSet::CIPHERTEXT_SIZE)
    secret = Bytes.new(LargestSet::SHARED_SECRET_SIZE)
    ciphertext_bytesize = LibC::SizeT.new(ciphertext.size)
    secret_bytesize = LibC::SizeT.new(secret.size)
    check(LibCrypto.beryl_kem_evp_pkey_encapsulate(context, ciphertext, pointerof(ciphertext_bytesize), secret, pointerof(secret_bytesize)), "encapsulate")
    {ciphertext[0, ciphertext_bytesize], secret[0, secret_bytesize]}
  ensure
    LibCrypto.beryl_kem_param_free(parameters) if parameters
    LibCrypto.beryl_kem_evp_pkey_ctx_free(context) if context
    LibCrypto.beryl_kem_evp_pkey_free(key) if key
  end

  def self.decapsulate(key : Void*, ciphertext : Bytes) : Bytes
    context = LibCrypto.beryl_kem_evp_pkey_ctx_new_from_pkey(nil, key, nil)
    check(LibCrypto.beryl_kem_evp_pkey_decapsulate_init(context, nil), "decapsulate init")
    secret = Bytes.new(LargestSet::SHARED_SECRET_SIZE)
    secret_bytesize = LibC::SizeT.new(secret.size)
    check(LibCrypto.beryl_kem_evp_pkey_decapsulate(context, secret, pointerof(secret_bytesize), ciphertext, ciphertext.size), "decapsulate")
    secret[0, secret_bytesize]
  ensure
    LibCrypto.beryl_kem_evp_pkey_ctx_free(context) if context
  end

  # Feeds *message* to *update* in one to eight random pieces.
  def self.in_random_pieces(message : Bytes, generator : Random::PCG32, & : Bytes ->) : Nil
    update_count = generator.rand(1..LibcryptoDifferential::LARGEST_UPDATE_COUNT)
    offset = 0
    (update_count - 1).times do
      piece_bytesize = generator.rand(0..(message.size - offset))
      yield message[offset, piece_bytesize]
      offset += piece_bytesize
    end
    yield message[offset, message.size - offset]
  end

  # Returns libcrypto's digest, or *output_bytesize* bytes of XOF output.
  def self.libcrypto_digest(digest : LibCrypto::EVP_MD, context : LibCrypto::EVP_MD_CTX, message : Bytes, output_bytesize : Int32, extendable : Bool) : Bytes
    check(LibCrypto.evp_digestinit_ex(context, digest, nil), "digest init")
    check(LibCrypto.evp_digestupdate(context, message, message.size), "digest update")
    output = Bytes.new(output_bytesize)
    if extendable
      check(LibCrypto.beryl_kem_evp_digest_final_xof(context, output, output.size), "digest final XOF")
    else
      digest_bytesize = 0_u32
      check(LibCrypto.evp_digestfinal_ex(context, output, pointerof(digest_bytesize)), "digest final")
    end
    output
  end
end

if RequestedSpecTag.includes?("differential")
  describe "differential against libcrypto", tags: "differential" do
    {% for algorithm, algorithm_number in [{"SHA3-256", "Beryl::Crypto::V1::SHA3_256", false},
                                           {"SHA3-512", "Beryl::Crypto::V1::SHA3_512", false},
                                           {"SHAKE128", "Beryl::Crypto::V1::SHAKE128", true},
                                           {"SHAKE256", "Beryl::Crypto::V1::SHAKE256", true}] %}
      it "kem {{ algorithm[0].id }} equals libcrypto on random messages, update splits{% if algorithm[2] %} and output splits{% end %}" do
        case_count = LibcryptoKemDifferential.case_count
        settings = LibcryptoDifferential.settings
        LibcryptoDifferential.describe_run("kem {{ algorithm[0].id }}", case_count)
        digest = LibCrypto.beryl_kem_evp_md_fetch(nil, {{ algorithm[0] }}, nil)
        context = LibCrypto.evp_md_ctx_new
        bytes_hashed = 0_u64

        case_count.times do |case_offset|
          case_number = settings.first_case + case_offset
          generator = LibcryptoDifferential.generator_for(400 + {{ algorithm_number }}, case_number)
          message = LibcryptoKemDifferential.random_bytes(generator, generator.rand(0..LibcryptoKemDifferential::LARGEST_MESSAGE))
          bytes_hashed += message.size
          beryl_function = {{ algorithm[1].id }}.new
          LibcryptoKemDifferential.in_random_pieces(message, generator) { |piece| beryl_function.update(piece) }

          {% if algorithm[2] %}
            output_bytesize = generator.rand(0..LibcryptoKemDifferential::LARGEST_XOF_OUTPUT)
            beryl_output = IO::Memory.new
            squeezed = 0
            generator.rand(0..LibcryptoKemDifferential::LARGEST_SQUEEZE_COUNT).times do
              part = generator.rand(0..(output_bytesize - squeezed))
              beryl_output.write(beryl_function.squeeze(part))
              squeezed += part
            end
            beryl_output.write(beryl_function.squeeze(output_bytesize - squeezed))
            beryl_bytes = beryl_output.to_slice
            libcrypto_bytes = LibcryptoKemDifferential.libcrypto_digest(digest, context, message, output_bytesize, true)
          {% else %}
            beryl_bytes = beryl_function.final
            libcrypto_bytes = LibcryptoKemDifferential.libcrypto_digest(digest, context, message, beryl_bytes.size, false)
          {% end %}

          unless beryl_bytes == libcrypto_bytes
            LibcryptoDifferential.report_mismatch(
              "kem {{ algorithm[0].id }}", case_number,
              "message of #{message.size} bytes, Beryl #{beryl_bytes.hexstring}, libcrypto #{libcrypto_bytes.hexstring}"
            )
          end
        end
        LibCrypto.evp_md_ctx_free(context)
        LibCrypto.beryl_kem_evp_md_free(digest)
        STDOUT.puts "differential kem {{ algorithm[0].id }}: #{case_count} cases, #{bytes_hashed} bytes, 0 mismatches"
      end
    {% end %}

    {% for kem, stream in {Beryl::Crypto::V1::MLKEM768 => 410, Beryl::Crypto::V1::MLKEM1024 => 411} %}
      it "kem #{{{ kem }}::PARAMETER_SET_NAME} matches libcrypto on seeded keys, both directions of encapsulation and implicit rejection" do
        case_count = LibcryptoKemDifferential.case_count
        settings = LibcryptoDifferential.settings
        LibcryptoDifferential.describe_run("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_count)

        case_count.times do |case_offset|
          case_number = settings.first_case + case_offset
          generator = LibcryptoDifferential.generator_for({{ stream }}, case_number)
          seed = LibcryptoKemDifferential.random_bytes(generator, 64)
          first_message = LibcryptoKemDifferential.random_bytes(generator, 32)
          second_message = LibcryptoKemDifferential.random_bytes(generator, 32)
          flipped_bit = generator.rand(0...(8 * {{ kem }}::CIPHERTEXT_SIZE))

          beryl_key = {{ kem }}::DecapsulationKey.from_seed(seed[0, 32], seed[32, 32])
          libcrypto_key = LibcryptoKemDifferential.key_from_seed({{ kem }}::PARAMETER_SET_NAME, seed)
          begin
            beryl_encapsulation_key = beryl_key.encapsulation_key.to_slice
            unless beryl_encapsulation_key == LibcryptoKemDifferential.public_key_bytes(libcrypto_key) &&
                   beryl_key.to_slice == LibcryptoKemDifferential.private_key_bytes(libcrypto_key)
              LibcryptoDifferential.report_mismatch("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_number, "keys from the seed differ", "matches")
            end

            # libcrypto encapsulates to Beryl's key; Beryl decapsulates.
            libcrypto_ciphertext, libcrypto_secret = LibcryptoKemDifferential.encapsulate({{ kem }}::PARAMETER_SET_NAME, beryl_encapsulation_key, first_message)
            beryl_encapsulation = beryl_key.encapsulation_key.encapsulate(first_message)
            unless beryl_encapsulation.ciphertext == libcrypto_ciphertext && beryl_encapsulation.shared_secret == libcrypto_secret
              LibcryptoDifferential.report_mismatch("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_number, "encapsulation with the same message differs", "matches")
            end
            unless beryl_key.decapsulate(libcrypto_ciphertext) == libcrypto_secret
              LibcryptoDifferential.report_mismatch("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_number, "Beryl decapsulated libcrypto's ciphertext to another secret", "matches")
            end

            # Beryl encapsulates to libcrypto's key; libcrypto decapsulates.
            beryl_to_libcrypto = {{ kem }}::EncapsulationKey.new(
              LibcryptoKemDifferential.public_key_bytes(libcrypto_key)).encapsulate(second_message)
            unless LibcryptoKemDifferential.decapsulate(libcrypto_key, beryl_to_libcrypto.ciphertext) == beryl_to_libcrypto.shared_secret
              LibcryptoDifferential.report_mismatch("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_number, "libcrypto decapsulated Beryl's ciphertext to another secret", "matches")
            end

            # One bit flipped: both reject implicitly, to the same J(z ‖ c).
            altered = beryl_to_libcrypto.ciphertext.dup
            altered[flipped_bit // 8] ^= 1_u8 << (flipped_bit % 8)
            beryl_rejection = beryl_key.decapsulate(altered)
            unless beryl_rejection == LibcryptoKemDifferential.decapsulate(libcrypto_key, altered) &&
                   beryl_rejection != beryl_to_libcrypto.shared_secret
              LibcryptoDifferential.report_mismatch("kem #{{{ kem }}::PARAMETER_SET_NAME}", case_number, "implicit rejection of bit #{flipped_bit} differs", "matches")
            end
          ensure
            LibCrypto.beryl_kem_evp_pkey_free(libcrypto_key)
          end
        end
        STDOUT.puts "differential kem #{{{ kem }}::PARAMETER_SET_NAME}: #{case_count} cases (seeded keys, encapsulation both ways, implicit rejection), 0 mismatches"
      end
    {% end %}
  end
end
