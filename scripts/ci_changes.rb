#!/usr/bin/ruby
# frozen_string_literal: true

# Selects which job groups of .github/workflows/ci.yml run for a pull request.
#
#   /usr/bin/ruby scripts/ci_changes.rb github-output
#   /usr/bin/ruby scripts/ci_changes.rb paths PATH [PATH...]
#
# Every push to main, every workflow_dispatch, and every pull request from a
# release branch (release/* or release-*) runs every group. On other pull
# requests, each changed path enables the job groups whose code, inputs or
# downstream callers can change:
#
#   spec           Specs, published vectors, linkage (x86-64, Crystal floor, AArch64, Windows x86-64 SHA-512)
#   constant_time  Valgrind secret taint, LLVM IR secret flow, dudect timing + replay
#   rsa            RSA constant-time timing (4 jobs) and libcrypto RSA differential (2 jobs)
#   ciphers        libcrypto cipher differentials (x86-64, portable, AArch64)
#   curves         libcrypto curve differentials (x86-64, AArch64)
#   kem            libcrypto 4.1.0 SHA-3, SHAKE and ML-KEM differentials (x86-64, AArch64)
#   certificates   Certificate differential against libcrypto and 1,000,000-input DER fuzzer
#   tls            TLS handshake fuzzer, OpenSSL/curl/Go interop, BoringSSL BoGo, tlsfuzzer
#
# Beryl layers bottom-up (src/beryl.cr): crypto -> encoding -> certificates -> tls.
# A change in encoding or certificates enables certificates and tls, never the
# crypto differentials or crypto timing suites. A change in tls enables tls and
# spec alone. A change that touches only unit or boundary specs under
# spec/beryl/ or spec/certificates/ enables spec alone (except
# spec/beryl/crypto/processor_cipher_instructions_spec.cr, which the cipher
# differential jobs run directly and which therefore enables spec and ciphers).
# A documentation-only, version-references-only or coverage-only change
# (.github/workflows/coverage.yml runs on its own) enables none of the compute
# groups, so each required check marks skipped at once. Any
# unrecognized or shared core path enables every group (fail-closed). The
# selector writes `complete=true` only after all eight boolean group outputs
# validate; if the selector job fails or emits an empty or partial output,
# every compute job runs in full.
#
# Ruby 2.6 or later, standard library only.

require "open3"
require "set"

class CiChanges
  GROUPS = %w[spec constant_time rsa ciphers curves kem certificates tls].freeze
  COMMIT_SHA = /\A[0-9a-f]{40}\z/.freeze
  MAX_CHANGED_PATHS = 10_000

  class InputError < ArgumentError; end

  DOCS_AND_METADATA_EXACT = Set.new(%w[
    .coverage-floor
    .gitignore
    .github/FUNDING.yml
    .github/workflows/coverage.yml
    .github/workflows/version-references.yml
    CHANGELOG.md
    LICENSE
    README.md
    SECURITY.md
    SUPPORT.md
    scripts/coverage.sh
    scripts/coverage_report.cr
    scripts/coverage_test.sh
    scripts/version_references.rb
    scripts/version_references.yml
    scripts/version_references_test.rb
  ]).freeze

  DOCS_AND_METADATA_PREFIXES = %w[
    .github/ISSUE_TEMPLATE/
    docs/
  ].freeze

  SPEC_ONLY_EXACT = Set.new(%w[
    scripts/generate_field_arithmetic.rb
    scripts/vendor_into.rb
    spec/beryl/crypto/processor_instructions_spec.cr
    spec/processor_dispatch_spec.cr
    spec/timing_check_replay_spec.cr
    spec/vectors_spec.cr
  ]).freeze

  SPEC_ONLY_PREFIXES = %w[
    bench/
    spec/certificates/
    spec/field_arithmetic/
    vendor/fiat-crypto/
  ].freeze

  CIPHER_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/armv8_cipher_instructions.cr
    src/beryl/crypto/x86_64_cipher_instructions.cr
    src/beryl/crypto/compatibility/advanced_encryption_standard_in_cipher_block_chaining_mode.cr
    src/beryl/crypto/compatibility/advanced_encryption_standard_in_counter_mode.cr
    src/beryl/crypto/compatibility/cipher_block_chaining_with_processor_instructions.cr
    src/beryl/crypto/v1/advanced_encryption_standard_in_galois_counter_mode.cr
    src/beryl/crypto/v1/authenticated_encryption.cr
    src/beryl/crypto/v1/authenticated_encryption_with_chacha20_and_poly1305.cr
    src/beryl/crypto/v1/authenticated_encryption_with_extended_nonce_chacha20_and_poly1305.cr
    src/beryl/crypto/v1/bitsliced_advanced_encryption_standard.cr
    src/beryl/crypto/v1/chacha20_stream_cipher.cr
    src/beryl/crypto/v1/chacha20_with_vector_instructions.cr
    src/beryl/crypto/v1/galois_counter_mode_with_processor_instructions.cr
    src/beryl/crypto/v1/galois_hash.cr
    src/beryl/crypto/v1/poly1305_one_time_authenticator.cr
    src/beryl/crypto/v1/poly1305_with_wide_multiplication.cr
  ]).freeze

  CURVE_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/field_arithmetic.cr
    src/beryl/crypto/v1/curve25519_field_element.cr
    src/beryl/crypto/v1/deterministic_signature_nonce.cr
    src/beryl/crypto/v1/diffie_hellman_over_curve25519.cr
    src/beryl/crypto/v1/edwards25519_group.cr
    src/beryl/crypto/v1/edwards25519_verification_arithmetic.cr
    src/beryl/crypto/v1/edwards_curve_signatures_over_curve25519.cr
    src/beryl/crypto/v1/elliptic_curve_p256.cr
    src/beryl/crypto/v1/elliptic_curve_p384.cr
    src/beryl/crypto/v1/elliptic_curve_signature_encoding.cr
    src/beryl/crypto/v1/prime_order_curve_arithmetic.cr
    src/beryl/crypto/v1/prime_order_curve_keys.cr
  ]).freeze

  RSA_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/v1/montgomery_arithmetic.cr
    src/beryl/crypto/v1/montgomery_multiplication_in_assembly.cr
    src/beryl/crypto/v1/montgomery_multiplication_with_integer_fused_multiply_add.cr
    src/beryl/crypto/v1/montgomery_multiplication_with_two_carry_chains.cr
    src/beryl/crypto/v1/rivest_shamir_adleman.cr
  ]).freeze

  KEM_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/v1/module_lattice_key_encapsulation.cr
    src/beryl/crypto/v1/module_lattice_key_encapsulation_768.cr
    src/beryl/crypto/v1/module_lattice_key_encapsulation_1024.cr
  ]).freeze

  KECCAK_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/v1/extendable_output_function.cr
    src/beryl/crypto/v1/extendable_output_function_with_128_bit_security.cr
    src/beryl/crypto/v1/extendable_output_function_with_256_bit_security.cr
    src/beryl/crypto/v1/keccak_permutation.cr
    src/beryl/crypto/v1/keccak_sponge.cr
    src/beryl/crypto/v1/secure_hash3_function.cr
    src/beryl/crypto/v1/secure_hash3_with_224_bit_digest.cr
    src/beryl/crypto/v1/secure_hash3_with_256_bit_digest.cr
    src/beryl/crypto/v1/secure_hash3_with_384_bit_digest.cr
    src/beryl/crypto/v1/secure_hash3_with_512_bit_digest.cr
  ]).freeze

  ML_DSA_SOURCE_EXACT = Set.new(%w[
    src/beryl/crypto/v1/module_lattice_digital_signature.cr
    src/beryl/crypto/v1/module_lattice_digital_signature_44.cr
    src/beryl/crypto/v1/module_lattice_digital_signature_65.cr
    src/beryl/crypto/v1/module_lattice_digital_signature_87.cr
  ]).freeze

  def self.all_enabled
    GROUPS.each_with_object({}) { |group, result| result[group] = true }
  end

  def self.release_branch?(branch_name)
    return false if branch_name.nil? || branch_name.empty?

    branch_name.start_with?("release/", "release-")
  end

  def self.select_for_event(event_name:, head_ref: nil, list_of_changed_paths: nil)
    raise InputError, "event_name must not be empty" if event_name.nil? || event_name.strip.empty?
    return all_enabled unless event_name == "pull_request"
    return all_enabled if release_branch?(head_ref)
    return all_enabled if list_of_changed_paths.nil?

    select_for_paths(list_of_changed_paths)
  end

  def self.select_for_paths(list_of_paths)
    raise InputError, "expected at least 1 changed path, got 0" if list_of_paths.empty?
    if list_of_paths.size > MAX_CHANGED_PATHS
      raise InputError, "changed path count #{list_of_paths.size} exceeds maximum #{MAX_CHANGED_PATHS}"
    end

    enabled = Set.new
    list_of_paths.each do |raw_path|
      path = validate_relative_path(raw_path)
      enabled.merge(groups_for_path(path))
    end
    GROUPS.each_with_object({}) { |group, result| result[group] = enabled.include?(group) }
  end

  def self.validate_commit_sha(label, sha)
    if sha.nil? || !COMMIT_SHA.match?(sha)
      raise InputError, "#{label} must be a 40-character lowercase hex commit SHA, got #{sha.inspect}"
    end

    sha
  end

  def self.validate_relative_path(path)
    raise InputError, "changed path must be a String, got #{path.class}" unless path.is_a?(String)
    raise InputError, "changed path must not be empty" if path.empty?
    raise InputError, "changed path must not contain NUL bytes" if path.include?("\0")
    if path.start_with?("/") || path.split("/").include?("..")
      raise InputError, "changed path must stay inside the repository: #{path.inspect}"
    end

    path
  end

  def self.groups_for_path(path)
    return [] if docs_or_metadata?(path)
    return %w[spec ciphers] if path == "spec/beryl/crypto/processor_cipher_instructions_spec.cr"
    return %w[spec] if spec_only?(path)

    # TLS layer and its interoperability / fuzzing / BoGo harnesses.
    if path == "src/beryl/tls.cr" || path.start_with?("src/beryl/tls/", "spec/bogo/", "scripts/bogo/",
                                                      "scripts/tlsfuzzer/", "examples/") ||
       %w[spec/fuzz/tls_handshake_fuzz.cr spec/support/tls_harness.cr spec/support/rfc8448_trace.cr
          spec/support/client_certificate_peer.cr].include?(path)
      return %w[spec tls]
    end

    # scripts/interop builds OpenSSL 4.1.0 for kem-differential as well as tls-interop and tls-tlsfuzzer.
    return %w[spec kem tls] if path.start_with?("scripts/interop/")

    # Encoding (DER/PEM) and X.509 certificates layer; TLS sits above certificates.
    if %w[src/beryl/encoding.cr src/beryl/certificates.cr].include?(path) ||
       path.start_with?("src/beryl/encoding/", "src/beryl/certificates/") ||
       %w[spec/support/der_writer.cr spec/support/test_certificate_authority.cr].include?(path)
      return %w[spec certificates tls]
    end

    if %w[spec/differential/libcrypto_certificate_differential.cr spec/fuzz/der_parser_fuzz.cr
          spec/fuzz/certificate_corpus.cr spec/support/x509_limbo.cr scripts/fetch_certificate_corpus.rb
          scripts/generate_sha1_signed_chains.sh scripts/update_certificate_data.rb].include?(path) ||
       path.start_with?("spec/vectors/x509-limbo/")
      return %w[spec certificates]
    end

    # Algorithm-specific crypto sources.
    if RSA_SOURCE_EXACT.include?(path) || path.start_with?("src/beryl/crypto/v1/rivest_shamir_adleman/")
      return %w[spec constant_time rsa certificates tls]
    end

    if CURVE_SOURCE_EXACT.include?(path) || path.start_with?("src/beryl/crypto/field_arithmetic/")
      return %w[spec constant_time curves certificates tls]
    end

    return %w[spec constant_time ciphers certificates tls] if CIPHER_SOURCE_EXACT.include?(path)

    if KEM_SOURCE_EXACT.include?(path) || path.start_with?("src/beryl/crypto/v1/module_lattice_key_encapsulation/")
      return %w[spec constant_time kem tls]
    end

    return %w[spec constant_time kem certificates tls] if KECCAK_SOURCE_EXACT.include?(path)

    if ML_DSA_SOURCE_EXACT.include?(path) || path.start_with?("src/beryl/crypto/v1/module_lattice_digital_signature/")
      return %w[spec constant_time certificates tls]
    end

    # Differential and constant-time specs and probes.
    if %w[spec/differential/libcrypto_rsa_differential_spec.cr spec/constant_time/rsa_timing_spec.cr].include?(path)
      return %w[spec rsa]
    end
    return %w[spec rsa certificates tls] if path == "spec/support/rsa_key_components.cr"
    return %w[spec ciphers] if path == "spec/differential/libcrypto_cipher_differential_spec.cr"
    return %w[spec curves] if path == "spec/differential/libcrypto_curve_differential_spec.cr"
    return %w[spec kem] if path == "spec/differential/libcrypto_kem_differential_spec.cr"
    return %w[spec rsa ciphers curves kem] if path == "spec/differential/libcrypto_differential_spec.cr"

    if %w[spec/constant_time/hmac_timing_spec.cr spec/constant_time/cipher_timing_spec.cr
          spec/support/timing_leak_measurement.cr spec/support/timing_check_replay.cr].include?(path)
      return %w[spec constant_time rsa]
    end

    if %w[spec/constant_time/public_key_timing_spec.cr spec/constant_time/kem_timing_spec.cr
          spec/constant_time/signature_timing_spec.cr scripts/constant_time_failures.rb
          scripts/constant_time_replay_flags.rb scripts/check_secret_flow.rb].include?(path) ||
       path.start_with?("spec/probes/")
      return %w[spec constant_time]
    end

    return %w[spec constant_time rsa curves certificates tls] if path == "spec/vectors/rfc/rfc8448.txt"

    if %w[scripts/fetch_vectors.rb spec/support/vector_file.cr spec/support/wycheproof.cr].include?(path) ||
       path.start_with?("spec/vectors/")
      return %w[spec constant_time rsa curves certificates]
    end

    if %w[spec/support/acvp.cr spec/support/cavp_ecdsa_file.cr spec/support/cavp_response_file.cr
          spec/support/rfc_hex_dump.cr spec/support/rfc_labeled_fields.cr
          spec/support/rfc_text_vectors.cr].include?(path)
      return %w[spec]
    end

    # Fail closed on shared core files, SHA-2 / HMAC / HKDF / PBKDF2, shard.yml, workflows, or new paths.
    GROUPS
  end

  def self.docs_or_metadata?(path)
    DOCS_AND_METADATA_EXACT.include?(path) ||
      DOCS_AND_METADATA_PREFIXES.any? { |prefix| path.start_with?(prefix) }
  end

  def self.spec_only?(path)
    return true if SPEC_ONLY_EXACT.include?(path)
    return true if SPEC_ONLY_PREFIXES.any? { |prefix| path.start_with?(prefix) }
    return true if path.start_with?("spec/beryl/") && path != "spec/beryl/crypto/processor_cipher_instructions_spec.cr"

    false
  end

  def self.changed_paths_from_git(repository_root, base_sha, head_sha, merge_sha: nil)
    validate_commit_sha("BASE_SHA", base_sha)
    validate_commit_sha("HEAD_SHA", head_sha)
    validate_commit_sha("MERGE_SHA", merge_sha) unless merge_sha.nil?

    branch_paths = diff_name_only_three_dot(repository_root, base_sha, head_sha)
    return nil if branch_paths.nil?

    paths = branch_paths.dup
    if merge_sha && merge_sha != head_sha
      merged_paths = diff_name_only_three_dot(repository_root, base_sha, merge_sha)
      return nil if merged_paths.nil?

      paths.concat(merged_paths)
    end

    paths.uniq!
    paths.empty? ? nil : paths
  end

  def self.diff_name_only_three_dot(repository_root, left_sha, right_sha)
    output, _stderr, status = Open3.capture3(
      "git", "-C", repository_root, "diff", "--no-renames", "--name-only", "-z", "#{left_sha}...#{right_sha}"
    )
    return nil unless status.success?

    output.split("\0").reject(&:empty?)
  end
  private_class_method :diff_name_only_three_dot

  def self.validate_selection(selection)
    raise InputError, "selection must be a Hash, got #{selection.class}" unless selection.is_a?(Hash)
    if selection.keys.sort != GROUPS.sort
      raise InputError, "selection keys #{selection.keys.sort.inspect} must equal #{GROUPS.sort.inspect}"
    end

    GROUPS.each do |group|
      value = selection.fetch(group)
      if value != true && value != false
        raise InputError, "selection[#{group.inspect}] must be true or false, got #{value.inspect}"
      end
    end
    selection
  end

  def self.format_github_output(selection)
    validate_selection(selection)
    lines = GROUPS.map { |group| "#{group}=#{selection.fetch(group)}" }
    lines << "complete=true"
    lines.join("\n")
  end
end

if $PROGRAM_NAME == __FILE__
  mode = ARGV.first
  begin
    case mode
    when "paths"
      list_of_paths = ARGV.drop(1)
      selection = CiChanges.select_for_paths(list_of_paths)
      puts CiChanges.format_github_output(selection)
    when "github-output"
      abort "usage: ci_changes.rb github-output | paths PATH [PATH...]" unless ARGV.size == 1
      event_name = ENV.fetch("EVENT_NAME", "")
      head_ref = ENV["HEAD_REF"]
      repository_root = File.expand_path("..", __dir__)
      list_of_paths = nil
      if event_name == "pull_request" && !CiChanges.release_branch?(head_ref)
        base_sha = ENV["BASE_SHA"]
        head_sha = ENV["HEAD_SHA"]
        merge_sha = ENV["MERGE_SHA"]
        shas_valid = base_sha && head_sha && merge_sha &&
                     CiChanges::COMMIT_SHA.match?(base_sha) &&
                     CiChanges::COMMIT_SHA.match?(head_sha) &&
                     CiChanges::COMMIT_SHA.match?(merge_sha)
        if shas_valid
          list_of_paths = CiChanges.changed_paths_from_git(
            repository_root, base_sha, head_sha, merge_sha: merge_sha
          )
        end
        if list_of_paths.nil?
          warn "ci_changes.rb: falling back to all groups (git diff unavailable or empty for #{base_sha}..#{head_sha} merge=#{merge_sha})"
        else
          warn "ci_changes.rb: #{list_of_paths.size} changed path(s): #{list_of_paths.first(20).join(", ")}"
        end
      end
      selection = CiChanges.select_for_event(
        event_name: event_name,
        head_ref: head_ref,
        list_of_changed_paths: list_of_paths
      )
      puts CiChanges.format_github_output(selection)
    else
      abort "usage: ci_changes.rb github-output | paths PATH [PATH...]"
    end
  rescue CiChanges::InputError => error
    abort error.message
  end
end
