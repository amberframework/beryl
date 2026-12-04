# Speed of Beryl's ML-KEM-768, SHAKE128 and SHA3-256 next to libcrypto's.
#
#     crystal-alpha build --release bench/kem_against_libcrypto.cr -o kem_against_libcrypto
#     ./kem_against_libcrypto
#
# Method (plans/BERYL_TLS_CRYPTO.md section 3.1), the same as
# bench/public_key_against_libcrypto.cr: both arms live in one binary and
# work on the same keys and inputs. A row is ten rounds, and in a round each
# arm runs for at least two seconds of processor time. Within a round the
# arms take turns of about five milliseconds, and the arm that goes first
# changes every turn. Each round gives one ratio, Beryl's operations per
# second divided by libcrypto's; the table reports the median of those
# ratios and their paired 95% interval.
#
# Rows:
# - "key generation" draws a new key pair from the system's random source
#   (`DecapsulationKey.generate` against `EVP_PKEY_generate`).
# - "encapsulate" encapsulates to a key read once beforehand (libcrypto
#   keeps its context between operations; Beryl keeps the expanded matrix).
# - "decapsulate" decapsulates a valid ciphertext.
# - SHAKE128 and SHA3-256 hash a 16 KiB message (32 bytes of output); their
#   rows add the throughput in MB/s (10^6 bytes per second).
#
# BERYL_BENCH_ALGORITHMS picks rows by algorithm name, separated by commas
# ("ML-KEM-768,SHAKE128"); BERYL_BENCH_SECONDS_PER_ARM and
# BERYL_BENCH_ROUNDS shorten a trial run.
require "openssl"
require "../src/beryl"

lib LibCrypto
  fun beryl_kem_bench_openssl_version = OpenSSL_version(kind : LibC::Int) : LibC::Char*
  fun beryl_kem_bench_evp_pkey_ctx_new_from_name = EVP_PKEY_CTX_new_from_name(library_context : Void*, name : LibC::Char*, properties : LibC::Char*) : Void*
  fun beryl_kem_bench_evp_pkey_ctx_new_from_pkey = EVP_PKEY_CTX_new_from_pkey(library_context : Void*, key : Void*, properties : LibC::Char*) : Void*
  fun beryl_kem_bench_evp_pkey_ctx_free = EVP_PKEY_CTX_free(context : Void*)
  fun beryl_kem_bench_evp_pkey_keygen_init = EVP_PKEY_keygen_init(context : Void*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_generate = EVP_PKEY_generate(context : Void*, key : Void**) : LibC::Int
  fun beryl_kem_bench_evp_pkey_free = EVP_PKEY_free(key : Void*)
  fun beryl_kem_bench_evp_pkey_get_raw_public_key = EVP_PKEY_get_raw_public_key(key : Void*, public_key : UInt8*, bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_get_raw_private_key = EVP_PKEY_get_raw_private_key(key : Void*, private_key : UInt8*, bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_encapsulate_init = EVP_PKEY_encapsulate_init(context : Void*, parameters : Void*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_encapsulate = EVP_PKEY_encapsulate(context : Void*, wrapped_key : UInt8*, wrapped_key_bytesize : LibC::SizeT*, secret : UInt8*, secret_bytesize : LibC::SizeT*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_decapsulate_init = EVP_PKEY_decapsulate_init(context : Void*, parameters : Void*) : LibC::Int
  fun beryl_kem_bench_evp_pkey_decapsulate = EVP_PKEY_decapsulate(context : Void*, secret : UInt8*, secret_bytesize : LibC::SizeT*, wrapped_key : UInt8*, wrapped_key_bytesize : LibC::SizeT) : LibC::Int
  fun beryl_kem_bench_evp_md_fetch = EVP_MD_fetch(library_context : Void*, algorithm : LibC::Char*, properties : LibC::Char*) : EVP_MD
  fun beryl_kem_bench_evp_digest_final_xof = EVP_DigestFinalXOF(context : EVP_MD_CTX, output : UInt8*, bytesize : LibC::SizeT) : LibC::Int
end

module KemAgainstLibcrypto
  SECONDS_PER_TURN =  0.005
  MESSAGE_BYTESIZE = 16_384
  OUTPUT_BYTESIZE  =     32
  ALGORITHM_NAME   = "ML-KEM-768"

  private alias MLKEM768 = Beryl::Crypto::V1::MLKEM768

  # Two-sided 95% points of Student's t distribution, by degrees of freedom.
  STUDENT_T_95_PERCENT = [12.706, 4.303, 3.182, 2.776, 2.571, 2.447, 2.365, 2.306, 2.262, 2.228,
                          2.201, 2.179, 2.160, 2.145, 2.131, 2.120, 2.110, 2.101, 2.093, 2.086]

  record Settings, seconds_per_arm : Float64, round_count : Int32, list_of_algorithms : Array(String)? do
    def self.from_environment : Settings
      new(
        ENV["BERYL_BENCH_SECONDS_PER_ARM"]?.try(&.to_f) || 2.0,
        ENV["BERYL_BENCH_ROUNDS"]?.try(&.to_i) || 10,
        ENV["BERYL_BENCH_ALGORITHMS"]?.try(&.split(',').map(&.strip)),
      )
    end

    def includes_algorithm?(algorithm : String) : Bool
      selected = list_of_algorithms
      selected.nil? || selected.includes?(algorithm)
    end
  end

  def self.check(result : LibC::Int, what : String) : Nil
    raise "libcrypto failed: #{what}" unless result == 1
  end

  # `CLOCK_THREAD_CPUTIME_ID` of <time.h>.
  THREAD_PROCESSOR_TIME_CLOCK = {% if flag?(:darwin) %} 16 {% else %} 3 {% end %}

  # Returns the processor time this thread has used, in seconds.
  def self.processor_seconds : Float64
    if LibC.clock_gettime(LibC::ClockidT.new(THREAD_PROCESSOR_TIME_CLOCK), out time) != 0
      raise RuntimeError.from_errno("clock_gettime")
    end
    time.tv_sec.to_f64 + time.tv_nsec.to_f64 / 1_000_000_000
  end

  # Returns how many calls of the slower arm fit in about one turn.
  def self.operations_per_turn(beryl_arm : Proc(Nil), libcrypto_arm : Proc(Nil)) : Int32
    started_at = processor_seconds
    beryl_arm.call
    libcrypto_arm.call
    seconds_per_pair = Math.max(processor_seconds - started_at, 1e-7)
    Math.max(1, (2 * SECONDS_PER_TURN / seconds_per_pair).to_i)
  end

  # Runs one round, the two arms taking turns until each has run for at
  # least *seconds_per_arm*. Returns each arm's operations per second.
  def self.operations_per_second_of_each_arm(seconds_per_arm : Float64, operations_per_turn : Int32,
                                             beryl_arm : Proc(Nil), libcrypto_arm : Proc(Nil)) : {Float64, Float64}
    operations = 0_i64
    beryl_seconds = 0.0
    libcrypto_seconds = 0.0
    beryl_goes_first = true
    while beryl_seconds < seconds_per_arm || libcrypto_seconds < seconds_per_arm
      first_arm, second_arm = beryl_goes_first ? {beryl_arm, libcrypto_arm} : {libcrypto_arm, beryl_arm}
      started_at = processor_seconds
      operations_per_turn.times { first_arm.call }
      changed_at = processor_seconds
      operations_per_turn.times { second_arm.call }
      finished_at = processor_seconds

      first_seconds = changed_at - started_at
      second_seconds = finished_at - changed_at
      beryl_seconds += beryl_goes_first ? first_seconds : second_seconds
      libcrypto_seconds += beryl_goes_first ? second_seconds : first_seconds
      operations += operations_per_turn
      beryl_goes_first = !beryl_goes_first
    end
    {operations / beryl_seconds, operations / libcrypto_seconds}
  end

  def self.median(list_of_values : Array(Float64)) : Float64
    sorted = list_of_values.sort
    middle = sorted.size // 2
    sorted.size.odd? ? sorted[middle] : (sorted[middle - 1] + sorted[middle]) / 2
  end

  # Returns the paired 95% interval of the ratio.
  def self.paired_interval(list_of_ratios : Array(Float64)) : {Float64, Float64}
    return {list_of_ratios[0], list_of_ratios[0]} if list_of_ratios.size < 2

    list_of_logarithms = list_of_ratios.map { |ratio| Math.log(ratio) }
    mean = list_of_logarithms.sum / list_of_logarithms.size
    variance = list_of_logarithms.sum { |logarithm| (logarithm - mean) ** 2 } / (list_of_logarithms.size - 1)
    student_t = STUDENT_T_95_PERCENT[list_of_logarithms.size - 2]? || 1.96
    half_width = student_t * Math.sqrt(variance / list_of_logarithms.size)
    {Math.exp(mean - half_width), Math.exp(mean + half_width)}
  end

  # States a ratio of Beryl's speed to libcrypto's as "N× as fast" or "N× slower".
  def self.describe_ratio(ratio : Float64) : String
    factor = ratio >= 1.0 ? ratio : 1.0 / ratio
    rounded = factor < 1.1 ? factor.round(3) : factor.round(2)
    ratio >= 1.0 ? "#{rounded}× as fast" : "#{rounded}× slower"
  end

  # Runs the rounds for one row and prints it. A row with
  # *bytes_per_operation* adds each arm's throughput in MB/s.
  def self.measure(io : IO, settings : Settings, algorithm : String, operation : String,
                   beryl_arm : Proc(Nil), libcrypto_arm : Proc(Nil), bytes_per_operation : Int32 = 0) : Nil
    return unless settings.includes_algorithm?(algorithm)

    operations_per_turn = operations_per_turn(beryl_arm, libcrypto_arm)
    list_of_beryl_speeds = [] of Float64
    list_of_libcrypto_speeds = [] of Float64
    list_of_ratios = [] of Float64
    settings.round_count.times do
      beryl_speed, libcrypto_speed = operations_per_second_of_each_arm(settings.seconds_per_arm, operations_per_turn, beryl_arm, libcrypto_arm)
      list_of_beryl_speeds << beryl_speed
      list_of_libcrypto_speeds << libcrypto_speed
      list_of_ratios << beryl_speed / libcrypto_speed
    end

    interval = paired_interval(list_of_ratios)
    beryl_median = median(list_of_beryl_speeds)
    libcrypto_median = median(list_of_libcrypto_speeds)
    throughput = ""
    if bytes_per_operation > 0
      throughput = " (#{(beryl_median * bytes_per_operation / 1e6).round(1)} MB/s against #{(libcrypto_median * bytes_per_operation / 1e6).round(1)} MB/s)"
    end
    io.puts "| #{algorithm} | #{operation}#{throughput} | #{beryl_median.round.to_i} | #{libcrypto_median.round.to_i} | " \
            "#{describe_ratio(median(list_of_ratios))} | #{describe_ratio(interval[0])} to #{describe_ratio(interval[1])} | " \
            "#{interval[0] >= 1.0 ? "yes" : "no"} |"
    io.flush
  end

  def self.libcrypto_generate : Void*
    context = LibCrypto.beryl_kem_bench_evp_pkey_ctx_new_from_name(nil, ALGORITHM_NAME, nil)
    begin
      check LibCrypto.beryl_kem_bench_evp_pkey_keygen_init(context), "keygen_init"
      key = Pointer(Void).null
      check LibCrypto.beryl_kem_bench_evp_pkey_generate(context, pointerof(key)), "generate"
      key
    ensure
      LibCrypto.beryl_kem_bench_evp_pkey_ctx_free(context)
    end
  end

  def self.libcrypto_encapsulate(context : Void*, ciphertext : Bytes, secret : Bytes) : Nil
    ciphertext_bytesize = LibC::SizeT.new(ciphertext.size)
    secret_bytesize = LibC::SizeT.new(secret.size)
    check LibCrypto.beryl_kem_bench_evp_pkey_encapsulate(context, ciphertext, pointerof(ciphertext_bytesize), secret, pointerof(secret_bytesize)), "encapsulate"
  end

  def self.libcrypto_decapsulate(context : Void*, ciphertext : Bytes, secret : Bytes) : Nil
    secret_bytesize = LibC::SizeT.new(secret.size)
    check LibCrypto.beryl_kem_bench_evp_pkey_decapsulate(context, secret, pointerof(secret_bytesize), ciphertext, ciphertext.size), "decapsulate"
  end

  def self.measure_ml_kem(io : IO, settings : Settings) : Nil
    libcrypto_key = libcrypto_generate
    encoded_key = Bytes.new(MLKEM768::ENCAPSULATION_KEY_SIZE)
    bytesize = LibC::SizeT.new(encoded_key.size)
    check LibCrypto.beryl_kem_bench_evp_pkey_get_raw_public_key(libcrypto_key, encoded_key, pointerof(bytesize)), "raw public key"
    expanded_key = Bytes.new(MLKEM768::DECAPSULATION_KEY_SIZE)
    bytesize = LibC::SizeT.new(expanded_key.size)
    check LibCrypto.beryl_kem_bench_evp_pkey_get_raw_private_key(libcrypto_key, expanded_key, pointerof(bytesize)), "raw private key"
    beryl_key = MLKEM768::DecapsulationKey.new(expanded_key)
    encapsulation_key = MLKEM768::EncapsulationKey.new(encoded_key)

    encapsulation_context = LibCrypto.beryl_kem_bench_evp_pkey_ctx_new_from_pkey(nil, libcrypto_key, nil)
    check LibCrypto.beryl_kem_bench_evp_pkey_encapsulate_init(encapsulation_context, nil), "encapsulate_init"
    decapsulation_context = LibCrypto.beryl_kem_bench_evp_pkey_ctx_new_from_pkey(nil, libcrypto_key, nil)
    check LibCrypto.beryl_kem_bench_evp_pkey_decapsulate_init(decapsulation_context, nil), "decapsulate_init"
    ciphertext = Bytes.new(MLKEM768::CIPHERTEXT_SIZE)
    secret = Bytes.new(MLKEM768::SHARED_SECRET_SIZE)

    encapsulation = encapsulation_key.encapsulate
    libcrypto_decapsulate(decapsulation_context, encapsulation.ciphertext, secret)
    unless secret == encapsulation.shared_secret && beryl_key.decapsulate(encapsulation.ciphertext) == secret
      raise "the two arms disagree on ML-KEM-768"
    end

    measure(io, settings, ALGORITHM_NAME, "key generation",
      -> { MLKEM768::DecapsulationKey.generate; nil },
      -> { LibCrypto.beryl_kem_bench_evp_pkey_free(libcrypto_generate); nil })
    measure(io, settings, ALGORITHM_NAME, "encapsulate",
      -> { encapsulation_key.encapsulate; nil },
      -> { libcrypto_encapsulate(encapsulation_context, ciphertext, secret); nil })
    measure(io, settings, ALGORITHM_NAME, "decapsulate",
      -> { beryl_key.decapsulate(encapsulation.ciphertext); nil },
      -> { libcrypto_decapsulate(decapsulation_context, encapsulation.ciphertext, secret); nil })
    LibCrypto.beryl_kem_bench_evp_pkey_ctx_free(encapsulation_context)
    LibCrypto.beryl_kem_bench_evp_pkey_ctx_free(decapsulation_context)
    LibCrypto.beryl_kem_bench_evp_pkey_free(libcrypto_key)
  end

  def self.libcrypto_hash(context : LibCrypto::EVP_MD_CTX, digest : LibCrypto::EVP_MD, message : Bytes, output : Bytes, extendable : Bool) : Nil
    check LibCrypto.evp_digestinit_ex(context, digest, nil), "DigestInit"
    check LibCrypto.evp_digestupdate(context, message, message.size), "DigestUpdate"
    if extendable
      check LibCrypto.beryl_kem_bench_evp_digest_final_xof(context, output, output.size), "DigestFinalXOF"
    else
      digest_bytesize = 0_u32
      check LibCrypto.evp_digestfinal_ex(context, output, pointerof(digest_bytesize)), "DigestFinal"
    end
  end

  def self.measure_hashes(io : IO, settings : Settings) : Nil
    message = Random::Secure.random_bytes(MESSAGE_BYTESIZE)
    output = Bytes.new(OUTPUT_BYTESIZE)
    context = LibCrypto.evp_md_ctx_new
    shake128 = LibCrypto.beryl_kem_bench_evp_md_fetch(nil, "SHAKE128", nil)
    sha3_256 = LibCrypto.beryl_kem_bench_evp_md_fetch(nil, "SHA3-256", nil)
    beryl_shake128 = Beryl::Crypto::V1::SHAKE128.new
    beryl_sha3_256 = Beryl::Crypto::V1::SHA3_256.new

    measure(io, settings, "SHAKE128", "16 KiB message, 32 bytes out",
      -> { beryl_shake128.reset.update(message).squeeze(output); nil },
      -> { libcrypto_hash(context, shake128, message, output, true); nil }, MESSAGE_BYTESIZE)
    measure(io, settings, "SHA3-256", "16 KiB message",
      -> { beryl_sha3_256.reset.update(message).final(output); nil },
      -> { libcrypto_hash(context, sha3_256, message, output, false); nil }, MESSAGE_BYTESIZE)
    LibCrypto.evp_md_ctx_free(context)
  end

  def self.run(io : IO) : Nil
    settings = Settings.from_environment
    io.puts "Beryl #{Beryl::VERSION} against #{String.new(LibCrypto.beryl_kem_bench_openssl_version(0))}"
    io.puts "#{settings.round_count} rounds, #{settings.seconds_per_arm} s of processor time per arm in each, the arms taking turns of about #{(SECONDS_PER_TURN * 1000).round.to_i} ms"
    io.puts "Data Independent Timing in use by Beryl: #{Beryl::Crypto::ProcessorFeatures::HAS_DATA_INDEPENDENT_TIMING}"
    io.puts
    io.puts "| Algorithm | Operation | Beryl operations/s (median) | libcrypto operations/s (median) | Beryl against libcrypto (median of rounds) | Paired 95% interval | At least as fast |"
    io.puts "|---|---|---|---|---|---|---|"
    measure_ml_kem(io, settings)
    measure_hashes(io, settings)
  end
end

KemAgainstLibcrypto.run(STDOUT)
