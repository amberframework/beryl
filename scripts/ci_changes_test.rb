#!/usr/bin/ruby
# frozen_string_literal: true

# /usr/bin/ruby scripts/ci_changes_test.rb
#
# Tests CiChanges against this repository's tracked files, fixture git
# histories, every subsystem dependency boundary, and invalid input edges.

require "fileutils"
require "minitest/autorun"
require "open3"
require "rbconfig"
require "tmpdir"
require "yaml"
require_relative "ci_changes"

class CiChangesUnitAndBoundaryTest < Minitest::Test
  SCRIPT = File.join(__dir__, "ci_changes.rb")
  REPOSITORY_ROOT = File.expand_path("..", __dir__)

  REQUIRED_MAIN_STATUS_CHECKS = [
    "Certificates against libcrypto, and the DER fuzzer",
    "Constant-time checks",
    "Constant-time timing check, RSA ((2048 bits))",
    "Constant-time timing check, RSA ((3072 bits))",
    "Constant-time timing check, RSA ((4096 bits))",
    "Constant-time timing check, RSA (OAEP)",
    "Differential against libcrypto, RSA (ubuntu-24.04)",
    "Differential against libcrypto, RSA (ubuntu-24.04-arm)",
    "Differential against libcrypto, ciphers (portable ciphers alone on ubuntu-24.04)",
    "Differential against libcrypto, ciphers (the code the processor selects on ubuntu-24.04)",
    "Differential against libcrypto, ciphers (the code the processor selects on ubuntu-24.04-arm)",
    "Differential against libcrypto, curves (ubuntu-24.04)",
    "Differential against libcrypto, curves (ubuntu-24.04-arm)",
    "Linux on AArch64 (hash and cipher instructions found at run time)",
    "Specs, published vectors, linkage",
    "TLS against BoringSSL's test suite, BoGo (pinned commit)",
    "TLS against OpenSSL, curl and Go (pinned and checked by sha256)",
    "TLS against tlsfuzzer's TLS 1.3 scripts (pinned commits)",
    "TLS handshake fuzzer",
  ].freeze

  def test_golden_spec_only_change_enables_spec_alone
    selection = CiChanges.select_for_paths(["spec/beryl/crypto/v1/aes_gcm_limits_spec.cr"])
    expected = {
      "spec" => true,
      "constant_time" => false,
      "rsa" => false,
      "ciphers" => false,
      "curves" => false,
      "kem" => false,
      "certificates" => false,
      "tls" => false,
    }
    assert_equal expected, selection
  end

  def test_docs_version_references_and_coverage_changes_enable_no_compute_groups
    list_of_doc_paths = %w[
      README.md
      CHANGELOG.md
      LICENSE
      SECURITY.md
      SUPPORT.md
      .gitignore
      .github/FUNDING.yml
      .github/ISSUE_TEMPLATE/bug.yml
      .github/workflows/version-references.yml
      docs/tls.md
      docs/brand/verified-dark.svg
      scripts/version_references.rb
      scripts/version_references.yml
      scripts/version_references_test.rb
      .coverage-floor
      .github/workflows/coverage.yml
      scripts/coverage.sh
      scripts/coverage_report.cr
      scripts/coverage_test.sh
    ]
    selection = CiChanges.select_for_paths(list_of_doc_paths)
    CiChanges::GROUPS.each do |group|
      refute selection.fetch(group), "expected #{group} to be false for docs-only changes"
    end
  end

  def test_layering_tls_only_enables_spec_and_tls_only
    selection = CiChanges.select_for_paths(["src/beryl/tls/socket.cr", "spec/beryl/tls/socket_spec.cr"])
    assert_equal %w[spec tls], enabled_groups(selection)
  end

  def test_layering_certificates_and_encoding_propagate_to_tls_but_not_crypto
    %w[src/beryl/encoding/distinguished_encoding_rules.cr src/beryl/certificates/certificate.cr].each do |path|
      selection = CiChanges.select_for_paths([path])
      assert_equal %w[spec certificates tls], enabled_groups(selection), "wrong groups for #{path}"
    end
  end

  def test_crypto_subsystems_enable_own_differentials_and_downstream_layers
    assert_equal %w[spec constant_time rsa certificates tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/v1/rivest_shamir_adleman.cr"]))
    assert_equal %w[spec constant_time curves certificates tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/field_arithmetic/p256_field.cr"]))
    assert_equal %w[spec constant_time ciphers certificates tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/v1/chacha20_with_vector_instructions.cr"]))
    assert_equal %w[spec constant_time kem tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/v1/module_lattice_key_encapsulation_768.cr"]))
    assert_equal %w[spec constant_time kem certificates tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/v1/keccak_permutation.cr"]))
    assert_equal %w[spec constant_time certificates tls],
                 enabled_groups(CiChanges.select_for_paths(["src/beryl/crypto/v1/module_lattice_digital_signature_87.cr"]))
  end

  def test_cipher_timing_spec_propagates_to_rsa_timing_which_requires_it
    selection = CiChanges.select_for_paths(["spec/constant_time/cipher_timing_spec.cr"])
    assert_equal %w[spec constant_time rsa], enabled_groups(selection)
  end

  def test_processor_cipher_instructions_spec_enables_ciphers_differential
    selection = CiChanges.select_for_paths(["spec/beryl/crypto/processor_cipher_instructions_spec.cr"])
    assert_equal %w[spec ciphers], enabled_groups(selection)
  end

  def test_interop_scripts_enable_kem_differential_as_well_as_tls
    selection = CiChanges.select_for_paths(["scripts/interop/install_tools.rb"])
    assert_equal %w[spec kem tls], enabled_groups(selection)
  end

  def test_shared_vector_file_reader_selects_rsa_timing_and_curve_differentials
    selection = CiChanges.select_for_paths(["spec/support/vector_file.cr"])
    assert_equal %w[spec constant_time rsa curves certificates], enabled_groups(selection)

    rsa_helper_selection = CiChanges.select_for_paths(["spec/support/rsa_key_components.cr"])
    assert_equal %w[spec rsa certificates tls], enabled_groups(rsa_helper_selection)
  end

  def test_rfc8448_vector_alone_and_with_manifest_selects_tls_handshake_fuzzer
    alone = CiChanges.select_for_paths(["spec/vectors/rfc/rfc8448.txt"])
    assert_equal %w[spec constant_time rsa curves certificates tls], enabled_groups(alone)

    with_manifest = CiChanges.select_for_paths(["spec/vectors/rfc/rfc8448.txt", "spec/vectors/manifest.json"])
    assert_equal %w[spec constant_time rsa curves certificates tls], enabled_groups(with_manifest)

    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    tls_fuzz_job = ci_yaml.fetch("jobs").fetch("tls-fuzz")
    assert_equal "TLS handshake fuzzer", tls_fuzz_job.fetch("name")

    [alone, with_manifest].each do |selection|
      step_outputs = parse_github_output(CiChanges.format_github_output(selection))
      changes_outputs = evaluate_changes_job_outputs(ci_yaml, step_outputs)
      assert_equal true, evaluate_compute_job_if(
        tls_fuzz_job,
        changes_result: "success",
        changes_outputs: changes_outputs,
        first_runner_result: "success",
        workflow_cancelled: false
      )
    end
  end

  def test_every_spec_support_helper_enables_all_non_unit_job_groups_that_consume_it
    support_files = Dir.glob("spec/support/*.cr", base: REPOSITORY_ROOT).sort
    refute_empty support_files

    group_sources = {
      "constant_time" => Dir.glob("spec/probes/{secret_flow,secret_taint,processor_dispatch}.cr", base: REPOSITORY_ROOT) +
                         (Dir.glob("spec/constant_time/*.cr", base: REPOSITORY_ROOT) - ["spec/constant_time/rsa_timing_spec.cr"]),
      "rsa" => %w[spec/constant_time/rsa_timing_spec.cr spec/differential/libcrypto_rsa_differential_spec.cr],
      "ciphers" => %w[spec/beryl/crypto/processor_cipher_instructions_spec.cr
                      spec/differential/libcrypto_cipher_differential_spec.cr],
      "curves" => %w[spec/differential/libcrypto_curve_differential_spec.cr],
      "kem" => %w[spec/differential/libcrypto_kem_differential_spec.cr],
      "certificates" => %w[spec/differential/libcrypto_certificate_differential.cr
                           spec/fuzz/der_parser_fuzz.cr spec/fuzz/certificate_corpus.cr],
      "tls" => %w[spec/fuzz/tls_handshake_fuzz.cr] + Dir.glob("spec/bogo/*.cr", base: REPOSITORY_ROOT),
    }

    support_contents = support_files.each_with_object({}) do |support_path, map|
      map[support_path] = File.read(File.join(REPOSITORY_ROOT, support_path), encoding: "UTF-8")
    end

    support_files.each do |support_path|
      content = support_contents.fetch(support_path)
      selection = CiChanges.select_for_paths([support_path])
      assert selection.fetch("spec"), "expected spec=true for #{support_path}"

      # Helpers that reopen Beryl types or register global Spec hooks run inside every spec_helper consumer.
      if content.match?(/^\s*(?:module|class|struct)\s+Beryl\b/) || content.match?(/\bSpec\.(?:before|after|around)_/)
        assert_equal CiChanges::GROUPS, enabled_groups(selection),
                     "expected #{support_path} (reopens Beryl or hooks Spec) to fail closed to all groups"
        next
      end

      basename = File.basename(support_path, ".cr")
      # Include transitive support files that `require "./<basename>"`.
      dependent_support = support_files.select do |other_path|
        other_path != support_path &&
          support_contents.fetch(other_path).match?(/^\s*require\s+"\.\/*#{Regexp.escape(basename)}"/)
      end
      declared_types = ([support_path] + dependent_support).flat_map do |path|
        support_contents.fetch(path).scan(/^\s*(?:module|class|struct)\s+([A-Z][A-Za-z0-9_]*)\b/).flatten
      end.uniq - %w[Beryl Crypto V1 Compatibility TLS Certificates Encoding Suite Step Authority]

      group_sources.each do |group, consumer_paths|
        used_by_group = consumer_paths.any? do |consumer_path|
          text = File.read(File.join(REPOSITORY_ROOT, consumer_path), encoding: "UTF-8")
          ([basename] + dependent_support.map { |dep| File.basename(dep, ".cr") }).any? do |stem|
            text.match?(/require\s+"[^"]*support\/#{Regexp.escape(stem)}"/)
          end || declared_types.any? { |type_name| text.match?(/\b#{Regexp.escape(type_name)}\b/) }
        end
        if used_by_group
          assert selection.fetch(group),
                 "expected #{support_path} to enable #{group} (referenced by #{group} suite)"
        end
      end
    end
  end

  def test_shared_core_workflow_and_unknown_paths_fail_closed_to_all_groups
    %w[
      .github/workflows/ci.yml
      scripts/ci_changes.rb
      scripts/ci_changes_test.rb
      shard.yml
      shard.lock
      src/beryl.cr
      src/beryl/crypto.cr
      src/beryl/crypto/processor_features.cr
      src/beryl/crypto/constant_time_selection.cr
      src/beryl/crypto/secret_wiping.cr
      src/beryl/crypto/v1/secure_hash_with_256_bit_digest.cr
      src/beryl/crypto/v1/hash_based_key_derivation_function.cr
      spec/spec_helper.cr
      spec/support/key_material_views.cr
      spec/support/module_lattice_digital_signature_vectors.cr
      spec/support/requested_spec_tag.cr
      spec/support/vector_case_count.cr
      src/beryl/new_unmapped_module.cr
    ].each do |path|
      selection = CiChanges.select_for_paths([path])
      assert_equal CiChanges::GROUPS, enabled_groups(selection), "expected #{path} to fail closed to all groups"
    end
  end

  def test_events_and_release_branches_run_all_groups
    %w[push workflow_dispatch schedule].each do |event_name|
      selection = CiChanges.select_for_event(
        event_name: event_name,
        head_ref: "docs-edit",
        list_of_changed_paths: ["README.md"]
      )
      assert_equal CiChanges::GROUPS, enabled_groups(selection)
    end

    %w[release/0.3.0 release-0.3.0].each do |release_branch|
      selection = CiChanges.select_for_event(
        event_name: "pull_request",
        head_ref: release_branch,
        list_of_changed_paths: ["README.md"]
      )
      assert_equal CiChanges::GROUPS, enabled_groups(selection)
    end
  end

  # --- Boundary tests: path count limits (1..MAX_CHANGED_PATHS) ---

  def test_at_the_boundary_smallest_valid_path_count_one
    selection = CiChanges.select_for_paths(["README.md"])
    assert_equal [], enabled_groups(selection)
  end

  def test_just_past_the_boundary_zero_paths_raises_input_error
    error = assert_raises(CiChanges::InputError) do
      CiChanges.select_for_paths([])
    end
    assert_equal "expected at least 1 changed path, got 0", error.message
  end

  def test_at_the_boundary_largest_valid_path_count
    paths = Array.new(CiChanges::MAX_CHANGED_PATHS, "README.md")
    selection = CiChanges.select_for_paths(paths)
    assert_equal [], enabled_groups(selection)
  end

  def test_just_past_the_boundary_above_largest_valid_path_count_raises_input_error
    paths = Array.new(CiChanges::MAX_CHANGED_PATHS + 1, "README.md")
    error = assert_raises(CiChanges::InputError) do
      CiChanges.select_for_paths(paths)
    end
    assert_equal "changed path count 10001 exceeds maximum 10000", error.message
  end

  # --- Boundary tests: operation-breaking inputs (type, empty, NUL, traversal, commit SHA bounds) ---

  def test_operation_breaking_path_inputs_raise_specific_input_errors
    error = assert_raises(CiChanges::InputError) { CiChanges.select_for_paths([nil]) }
    assert_equal "changed path must be a String, got NilClass", error.message

    error = assert_raises(CiChanges::InputError) { CiChanges.select_for_paths([""]) }
    assert_equal "changed path must not be empty", error.message

    error = assert_raises(CiChanges::InputError) { CiChanges.select_for_paths(["README.md\0extra"]) }
    assert_equal "changed path must not contain NUL bytes", error.message

    ["/etc/passwd", "../outside.cr", "src/../../outside.cr"].each do |bad_path|
      error = assert_raises(CiChanges::InputError) { CiChanges.select_for_paths([bad_path]) }
      assert_includes error.message, "changed path must stay inside the repository"
    end
  end

  def test_commit_sha_boundaries
    valid_min = "0" * 40
    valid_max = "f" * 40
    assert_equal valid_min, CiChanges.validate_commit_sha("BASE_SHA", valid_min)
    assert_equal valid_max, CiChanges.validate_commit_sha("HEAD_SHA", valid_max)

    ["0" * 39, "0" * 41, "G" + ("0" * 39), "A" * 40, "", nil].each do |invalid_sha|
      error = assert_raises(CiChanges::InputError) do
        CiChanges.validate_commit_sha("BASE_SHA", invalid_sha)
      end
      assert_includes error.message, "BASE_SHA must be a 40-character lowercase hex commit SHA"
    end
  end

  def test_format_github_output_emits_complete_true_only_after_all_eight_boolean_outputs_validate
    formatted = CiChanges.format_github_output(CiChanges.select_for_paths(["README.md"]))
    lines = formatted.lines.map(&:strip)
    assert_equal 9, lines.size
    assert_equal "complete=true", lines.last
    assert_equal (CiChanges::GROUPS + ["complete"]).sort, parse_github_output(formatted).keys.sort

    # Missing any of the eight groups refuses to emit complete=true.
    incomplete = CiChanges.all_enabled
    incomplete.delete("tls")
    error = assert_raises(CiChanges::InputError) { CiChanges.format_github_output(incomplete) }
    assert_includes error.message, "selection keys"

    # Extra unknown group refuses to emit complete=true.
    extra = CiChanges.all_enabled.merge("unexpected" => false)
    error = assert_raises(CiChanges::InputError) { CiChanges.format_github_output(extra) }
    assert_includes error.message, "selection keys"

    # Non-boolean value in any group refuses to emit complete=true.
    [nil, "", "false", "true", 0].each do |non_boolean|
      bad_value = CiChanges.all_enabled.merge("spec" => non_boolean)
      error = assert_raises(CiChanges::InputError) { CiChanges.format_github_output(bad_value) }
      assert_includes error.message, 'selection["spec"] must be true or false'
    end

    error = assert_raises(CiChanges::InputError) { CiChanges.format_github_output(nil) }
    assert_equal "selection must be a Hash, got NilClass", error.message
  end

  def test_empty_event_name_raises_input_error
    ["", "   ", nil].each do |bad_event|
      error = assert_raises(CiChanges::InputError) do
        CiChanges.select_for_event(event_name: bad_event, list_of_changed_paths: ["README.md"])
      end
      assert_equal "event_name must not be empty", error.message
    end
  end

  # --- Repository & Git integration tests ---

  def test_every_tracked_file_in_this_repository_classifies_cleanly
    output, status = Open3.capture2("git", "-C", REPOSITORY_ROOT, "ls-files", "-z")
    assert status.success?, "git ls-files failed"
    tracked = output.split("\0").reject(&:empty?)
    refute_empty tracked

    tracked.each do |path|
      selection = CiChanges.select_for_paths([path])
      assert_equal CiChanges::GROUPS, selection.keys
      # Any non-doc file must at minimum run the core spec suite.
      unless CiChanges.docs_or_metadata?(path)
        assert selection.fetch("spec"), "expected spec=true for non-doc tracked path #{path}"
      end
    end
  end

  def test_cli_github_output_reads_three_dot_merge_base_diff_in_fixture_git_repo
    Dir.mktmpdir("ci-changes-git-") do |dir|
      git(dir, "init", "-q")
      git(dir, "config", "user.email", "ci@example.com")
      git(dir, "config", "user.name", "CI Test")

      FileUtils.mkdir_p(File.join(dir, "src/beryl/tls"))
      FileUtils.mkdir_p(File.join(dir, "src/beryl/crypto/v1"))
      File.write(File.join(dir, "README.md"), "base\n")
      File.write(File.join(dir, "src/beryl/tls/socket.cr"), "base\n")
      File.write(File.join(dir, "src/beryl/crypto/v1/rivest_shamir_adleman.cr"), "base\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "initial")
      fork_point = git_rev_parse(dir, "HEAD")

      # Advance main with an RSA change AFTER the branch forked; three-dot diff
      # base...head must NOT blame the PR for main's RSA commit.
      File.write(File.join(dir, "src/beryl/crypto/v1/rivest_shamir_adleman.cr"), "main moved\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "main rsa commit")
      base_sha = git_rev_parse(dir, "HEAD")

      git(dir, "checkout", "-q", "-b", "feature/tls-only", fork_point)
      File.write(File.join(dir, "src/beryl/tls/socket.cr"), "branch tls change\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "branch tls commit")
      head_sha = git_rev_parse(dir, "HEAD")

      paths = CiChanges.changed_paths_from_git(dir, base_sha, head_sha)
      assert_equal ["src/beryl/tls/socket.cr"], paths

      git(dir, "checkout", "-q", "-b", "gh-merge-tls", base_sha)
      git(dir, "merge", "-q", "--no-edit", head_sha)
      merge_sha = git_rev_parse(dir, "HEAD")

      # Also test the CLI subprocess end-to-end by copying the script into the fixture repo.
      FileUtils.mkdir_p(File.join(dir, "scripts"))
      FileUtils.cp(SCRIPT, File.join(dir, "scripts/ci_changes.rb"))
      env = {
        "EVENT_NAME" => "pull_request",
        "HEAD_REF" => "feature/tls-only",
        "BASE_SHA" => base_sha,
        "HEAD_SHA" => head_sha,
        "MERGE_SHA" => merge_sha,
      }
      stdout, _stderr, status = Open3.capture3(env, RbConfig.ruby, File.join(dir, "scripts/ci_changes.rb"), "github-output")
      assert status.success?
      parsed = stdout.lines.map { |line| line.strip.split("=", 2) }.to_h
      assert_equal "true", parsed["spec"]
      assert_equal "true", parsed["tls"]
      assert_equal "false", parsed["rsa"]
      assert_equal "false", parsed["constant_time"]
      assert_equal "false", parsed["certificates"]
      assert_equal "true", parsed["complete"]
      assert_equal "complete=true", stdout.lines.last.strip
    end
  end

  def test_cli_github_output_falls_back_to_all_groups_on_empty_diff_unavailable_sha_or_missing_sha_env
    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    compute_jobs = ci_yaml.fetch("jobs").select { |_job_id, job| Array(job["needs"]).include?("changes") }
    assert_equal 24, compute_jobs.size

    Dir.mktmpdir("ci-changes-fallback-") do |dir|
      git(dir, "init", "-q")
      git(dir, "config", "user.email", "ci@example.com")
      git(dir, "config", "user.name", "CI Test")

      # Commit only README.md on base and a second README.md edit on branch so a valid
      # non-fallback diff would select zero groups; every single fallback case below is
      # isolated as the sole reason all 8 groups run.
      File.write(File.join(dir, "README.md"), "docs base\n")
      git(dir, "add", "README.md")
      git(dir, "commit", "-q", "-m", "initial docs commit")
      base_sha = git_rev_parse(dir, "HEAD")

      File.write(File.join(dir, "README.md"), "docs branch edit\n")
      git(dir, "add", "README.md")
      git(dir, "commit", "-q", "-m", "branch docs edit")
      head_sha = git_rev_parse(dir, "HEAD")
      merge_sha = head_sha
      unavailable_zero_sha = "0" * 40
      unavailable_max_sha = "f" * 40

      # Direct unit checks on changed_paths_from_git returning nil for empty diff and unavailable objects.
      assert_nil CiChanges.changed_paths_from_git(dir, head_sha, head_sha)
      assert_nil CiChanges.changed_paths_from_git(dir, unavailable_zero_sha, head_sha)
      assert_nil CiChanges.changed_paths_from_git(dir, base_sha, unavailable_max_sha)
      assert_nil CiChanges.changed_paths_from_git(dir, base_sha, head_sha, merge_sha: unavailable_max_sha)
      error = assert_raises(CiChanges::InputError) do
        CiChanges.changed_paths_from_git(dir, base_sha, head_sha, merge_sha: "not-a-sha")
      end
      assert_includes error.message, "MERGE_SHA must be a 40-character lowercase hex commit SHA"

      FileUtils.mkdir_p(File.join(dir, "scripts"))
      fixture_script = File.join(dir, "scripts/ci_changes.rb")
      FileUtils.cp(SCRIPT, fixture_script)

      # Sanity-check that with all three valid SHAs on this docs-only diff, zero compute groups are selected.
      valid_stdout, _valid_stderr, valid_status = Open3.capture3(
        {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/valid-diff",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => merge_sha,
        },
        RbConfig.ruby,
        fixture_script,
        "github-output"
      )
      assert valid_status.success?
      valid_parsed = parse_github_output(valid_stdout)
      CiChanges::GROUPS.each { |group| assert_equal "false", valid_parsed.fetch(group) }
      assert_equal "true", valid_parsed.fetch("complete")

      fallback_envs = {
        "identical_base_head_and_merge" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/no-diff",
          "BASE_SHA" => head_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => head_sha,
        },
        "unavailable_base_sha" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/shallow-base",
          "BASE_SHA" => unavailable_zero_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => merge_sha,
        },
        "unavailable_head_sha" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/missing-head",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => unavailable_max_sha,
          "MERGE_SHA" => merge_sha,
        },
        "unavailable_merge_sha" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/missing-merge",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => unavailable_max_sha,
        },
        "missing_base_sha_env" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/no-base-env",
          "BASE_SHA" => nil,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => merge_sha,
        },
        "missing_head_sha_env" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/no-head-env",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => nil,
          "MERGE_SHA" => merge_sha,
        },
        "missing_merge_sha_env" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/no-merge-env",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => nil,
        },
        "missing_all_sha_envs" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/no-sha-envs",
          "BASE_SHA" => nil,
          "HEAD_SHA" => nil,
          "MERGE_SHA" => nil,
        },
        "empty_sha_envs" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/empty-sha-envs",
          "BASE_SHA" => "",
          "HEAD_SHA" => "",
          "MERGE_SHA" => "",
        },
        "empty_merge_sha_env" => {
          "EVENT_NAME" => "pull_request",
          "HEAD_REF" => "docs/empty-merge",
          "BASE_SHA" => base_sha,
          "HEAD_SHA" => head_sha,
          "MERGE_SHA" => "",
        },
      }

      fallback_envs.each do |case_name, env|
        stdout, stderr, status = Open3.capture3(env, RbConfig.ruby, fixture_script, "github-output")
        assert status.success?, "expected successful fallback exit for #{case_name}, got stderr: #{stderr}"
        assert_includes stderr, "falling back to all groups"

        step_outputs = parse_github_output(stdout)
        assert_equal (CiChanges::GROUPS + ["complete"]).sort, step_outputs.keys.sort,
                     "expected all 8 groups + complete for #{case_name}"
        CiChanges::GROUPS.each do |group|
          assert_equal "true", step_outputs.fetch(group),
                       "expected #{group}=true on fallback case #{case_name}"
        end
        assert_equal "true", step_outputs.fetch("complete"),
                     "expected complete=true on fallback case #{case_name}"
        assert_equal "complete=true", stdout.lines.last.strip

        changes_outputs = evaluate_changes_job_outputs(ci_yaml, step_outputs)
        assert_equal "true", changes_outputs.fetch("complete")
        compute_jobs.each do |job_id, job|
          should_run = evaluate_compute_job_if(
            job,
            changes_result: "success",
            changes_outputs: changes_outputs,
            first_runner_result: "success",
            workflow_cancelled: false
          )
          assert_equal true, should_run,
                       "expected compute job #{job_id} to run on fallback case #{case_name}"
        end
      end
    end
  end

  def test_git_rename_feeds_both_old_and_new_paths_and_treats_renamed_source_as_source_change
    Dir.mktmpdir("ci-changes-rename-") do |dir|
      git(dir, "init", "-q")
      git(dir, "config", "user.email", "ci@example.com")
      git(dir, "config", "user.name", "CI Test")
      git(dir, "config", "diff.renames", "true")

      FileUtils.mkdir_p(File.join(dir, "docs"))
      FileUtils.mkdir_p(File.join(dir, "src/beryl/crypto/v1"))
      FileUtils.mkdir_p(File.join(dir, "src/beryl/tls"))
      source_body = (1..20).map { |line_number| "# RSA source line #{line_number}" }.join("\n") + "\n"
      File.write(File.join(dir, "README.md"), (1..20).map { |n| "readme line #{n}" }.join("\n") + "\n")
      File.write(File.join(dir, "src/beryl/crypto/v1/rivest_shamir_adleman.cr"), source_body)
      File.write(File.join(dir, "src/beryl/tls/socket.cr"), (1..20).map { |n| "tls line #{n}" }.join("\n") + "\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "initial")
      base_sha = git_rev_parse(dir, "HEAD")

      # 1. Moving a tracked source file into docs/ must still feed the deleted source path into selection.
      git(dir, "checkout", "-q", "-b", "rename-source-to-docs", base_sha)
      git(dir, "mv", "src/beryl/crypto/v1/rivest_shamir_adleman.cr", "docs/rsa.md")
      git(dir, "commit", "-q", "-m", "move rsa source into docs")
      source_to_docs_sha = git_rev_parse(dir, "HEAD")

      renamed_paths = CiChanges.changed_paths_from_git(dir, base_sha, source_to_docs_sha)
      assert_equal ["docs/rsa.md", "src/beryl/crypto/v1/rivest_shamir_adleman.cr"], renamed_paths.sort
      assert_equal %w[spec constant_time rsa certificates tls],
                   enabled_groups(CiChanges.select_for_paths(renamed_paths))

      FileUtils.mkdir_p(File.join(dir, "scripts"))
      FileUtils.cp(SCRIPT, File.join(dir, "scripts/ci_changes.rb"))
      env = {
        "EVENT_NAME" => "pull_request",
        "HEAD_REF" => "rename-source-to-docs",
        "BASE_SHA" => base_sha,
        "HEAD_SHA" => source_to_docs_sha,
        "MERGE_SHA" => source_to_docs_sha,
      }
      stdout, _stderr, status = Open3.capture3(env, RbConfig.ruby, File.join(dir, "scripts/ci_changes.rb"), "github-output")
      assert status.success?
      parsed = parse_github_output(stdout)
      assert_equal "true", parsed["complete"]
      %w[spec constant_time rsa certificates tls].each do |expected_group|
        assert_equal "true", parsed[expected_group], "expected #{expected_group}=true when source file renamed to docs/"
      end

      # 2. Moving a documentation file into src/ must select the new source destination (failing closed).
      git(dir, "checkout", "-q", "-b", "rename-docs-to-source", base_sha)
      git(dir, "mv", "README.md", "src/beryl/moved_from_readme.cr")
      git(dir, "commit", "-q", "-m", "move readme into src")
      docs_to_source_sha = git_rev_parse(dir, "HEAD")

      docs_to_source_paths = CiChanges.changed_paths_from_git(dir, base_sha, docs_to_source_sha)
      assert_equal ["README.md", "src/beryl/moved_from_readme.cr"], docs_to_source_paths.sort
      assert_equal CiChanges::GROUPS, enabled_groups(CiChanges.select_for_paths(docs_to_source_paths))
    end
  end

  def test_rename_on_main_merged_with_branch_edit_selects_merged_destination_groups_as_well_as_branch_path
    Dir.mktmpdir("ci-changes-main-rename-") do |dir|
      git(dir, "init", "-q")
      git(dir, "config", "user.email", "ci@example.com")
      git(dir, "config", "user.name", "CI Test")
      git(dir, "config", "diff.renames", "true")

      FileUtils.mkdir_p(File.join(dir, "spec/beryl"))
      FileUtils.mkdir_p(File.join(dir, "spec/support"))
      FileUtils.mkdir_p(File.join(dir, "src/beryl/tls"))
      FileUtils.mkdir_p(File.join(dir, "src/beryl/crypto/v1"))
      helper_lines = (1..25).map { |line_number| "# shared helper line #{line_number}" }
      File.write(File.join(dir, "spec/beryl/local_helper_spec.cr"), helper_lines.join("\n") + "\n")
      File.write(File.join(dir, "src/beryl/tls/socket.cr"), (1..20).map { |n| "# tls line #{n}" }.join("\n") + "\n")
      File.write(File.join(dir, "src/beryl/crypto/v1/rivest_shamir_adleman.cr"), (1..20).map { |n| "# rsa line #{n}" }.join("\n") + "\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "fork point")
      fork_point = git_rev_parse(dir, "HEAD")

      # On main, move `spec/beryl/local_helper_spec.cr` (`spec`-only) to `spec/support/vector_file.cr`
      # (`spec`, `constant_time`, `rsa`, `curves`, `certificates`), AND also rename an unrelated RSA file
      # so we verify unrelated main renames do not pollute a separate TLS-only PR.
      git(dir, "mv", "spec/beryl/local_helper_spec.cr", "spec/support/vector_file.cr")
      git(dir, "mv", "src/beryl/crypto/v1/rivest_shamir_adleman.cr", "src/beryl/crypto/v1/montgomery_arithmetic.cr")
      git(dir, "commit", "-q", "-m", "main promotes helper to spec/support/vector_file.cr")
      base_sha = git_rev_parse(dir, "HEAD")

      # 1. PR branch edits the pre-rename path `spec/beryl/local_helper_spec.cr`.
      git(dir, "checkout", "-q", "-b", "pr/edit-pre-rename-helper", fork_point)
      edited_lines = helper_lines.dup
      edited_lines[12] = "# edited by PR branch on line 13"
      File.write(File.join(dir, "spec/beryl/local_helper_spec.cr"), edited_lines.join("\n") + "\n")
      git(dir, "add", ".")
      git(dir, "commit", "-q", "-m", "PR edits helper at old path")
      pr_head_sha = git_rev_parse(dir, "HEAD")

      # Simulate GitHub Actions `refs/pull/<N>/merge` checking out the merge of main (base_sha) and pr_head_sha.
      git(dir, "checkout", "-q", "-b", "gh-merge-1", base_sha)
      git(dir, "merge", "-q", "--no-edit", pr_head_sha)
      merge_sha = git_rev_parse(dir, "HEAD")

      paths = CiChanges.changed_paths_from_git(dir, base_sha, pr_head_sha, merge_sha: merge_sha)
      assert_equal ["spec/beryl/local_helper_spec.cr", "spec/support/vector_file.cr"], paths.sort
      assert_equal %w[spec constant_time rsa curves certificates],
                   enabled_groups(CiChanges.select_for_paths(paths))

      FileUtils.mkdir_p(File.join(dir, "scripts"))
      fixture_script = File.join(dir, "scripts/ci_changes.rb")
      FileUtils.cp(SCRIPT, fixture_script)
      env = {
        "EVENT_NAME" => "pull_request",
        "HEAD_REF" => "pr/edit-pre-rename-helper",
        "BASE_SHA" => base_sha,
        "HEAD_SHA" => pr_head_sha,
        "MERGE_SHA" => merge_sha,
      }
      stdout, _stderr, status = Open3.capture3(env, RbConfig.ruby, fixture_script, "github-output")
      assert status.success?
      parsed = parse_github_output(stdout)
      assert_equal "true", parsed.fetch("complete")
      %w[spec constant_time rsa curves certificates].each do |group|
        assert_equal "true", parsed.fetch(group), "expected #{group}=true after main renamed helper into spec/support/vector_file.cr"
      end
      %w[ciphers kem tls].each do |unaffected_group|
        assert_equal "false", parsed.fetch(unaffected_group), "unrelated main RSA rename must not enable #{unaffected_group}"
      end

      # With MERGE_SHA unset on this divergent rename fixture, the selector must NOT
      # silently drop back to branch-only paths (`spec` alone) — it must fall back to
      # all eight groups, `complete=true`, and select all 24 compute jobs in ci.yml.
      ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
      ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
      compute_jobs = ci_yaml.fetch("jobs").select { |_job_id, job| Array(job["needs"]).include?("changes") }
      assert_equal 24, compute_jobs.size

      no_merge_env = {
        "EVENT_NAME" => "pull_request",
        "HEAD_REF" => "pr/edit-pre-rename-helper",
        "BASE_SHA" => base_sha,
        "HEAD_SHA" => pr_head_sha,
        "MERGE_SHA" => nil,
      }
      no_merge_stdout, no_merge_stderr, no_merge_status = Open3.capture3(
        no_merge_env, RbConfig.ruby, fixture_script, "github-output"
      )
      assert no_merge_status.success?
      assert_includes no_merge_stderr, "falling back to all groups"
      no_merge_step_outputs = parse_github_output(no_merge_stdout)
      CiChanges::GROUPS.each do |group|
        assert_equal "true", no_merge_step_outputs.fetch(group),
                     "expected #{group}=true when MERGE_SHA is unset on divergent rename PR"
      end
      assert_equal "true", no_merge_step_outputs.fetch("complete")
      no_merge_changes_outputs = evaluate_changes_job_outputs(ci_yaml, no_merge_step_outputs)
      assert_equal "true", no_merge_changes_outputs.fetch("complete")
      compute_jobs.each do |job_id, job|
        assert_equal true, evaluate_compute_job_if(
          job,
          changes_result: "success",
          changes_outputs: no_merge_changes_outputs,
          first_runner_result: "success",
          workflow_cancelled: false
        ), "expected compute job #{job_id} to run when MERGE_SHA is unset"
      end

      # 2. A separate TLS-only PR forked from the same fork_point must NOT be blamed for main's renames.
      git(dir, "checkout", "-q", "-b", "pr/tls-only", fork_point)
      File.write(File.join(dir, "src/beryl/tls/socket.cr"), "# tls branch change\n" + File.read(File.join(dir, "src/beryl/tls/socket.cr")))
      git(dir, "add", "src/beryl/tls/socket.cr")
      git(dir, "commit", "-q", "-m", "PR edits tls socket only")
      tls_pr_head = git_rev_parse(dir, "HEAD")

      git(dir, "checkout", "-q", "-b", "gh-merge-2", base_sha)
      git(dir, "merge", "-q", "--no-edit", tls_pr_head)
      tls_merge_sha = git_rev_parse(dir, "HEAD")

      tls_paths = CiChanges.changed_paths_from_git(dir, base_sha, tls_pr_head, merge_sha: tls_merge_sha)
      assert_equal ["src/beryl/tls/socket.cr"], tls_paths
      assert_equal %w[spec tls], enabled_groups(CiChanges.select_for_paths(tls_paths))
    end
  end

  def test_concurrency_groups_serialize_main_pushes_isolate_manual_runs_and_cancel_superseded_prs
    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    version_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/version-references.yml")
    coverage_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/coverage.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    version_yaml = load_yaml_with_aliases(File.read(version_wf_path, encoding: "UTF-8"))
    coverage_yaml = load_yaml_with_aliases(File.read(coverage_wf_path, encoding: "UTF-8"))

    expected_group = "${{ github.workflow }}-${{ (github.event_name == 'pull_request' && format('pr-{0}', github.event.pull_request.number)) || (github.event_name == 'push' && github.ref == 'refs/heads/main' && 'main') || github.run_id }}"
    expected_cancel = "${{ github.event_name == 'pull_request' }}"

    [[ci_yaml, "CI"], [version_yaml, "Version references"], [coverage_yaml, "Coverage"]].each do |workflow, workflow_name|
      concurrency = workflow.fetch("concurrency")
      assert_equal expected_group, concurrency.fetch("group")
      assert_equal expected_cancel, concurrency.fetch("cancel-in-progress")

      # Two pushes on the same pull request share one group and cancel superseded runs.
      pr_first = evaluate_workflow_concurrency(
        concurrency,
        workflow: workflow_name,
        event_name: "pull_request",
        ref: "refs/pull/253/merge",
        pr_number: 253,
        run_id: "48870001"
      )
      pr_second = evaluate_workflow_concurrency(
        concurrency,
        workflow: workflow_name,
        event_name: "pull_request",
        ref: "refs/pull/253/merge",
        pr_number: 253,
        run_id: "48870002"
      )
      other_pr = evaluate_workflow_concurrency(
        concurrency,
        workflow: workflow_name,
        event_name: "pull_request",
        ref: "refs/pull/254/merge",
        pr_number: 254,
        run_id: "48870003"
      )
      assert_equal "#{workflow_name}-pr-253", pr_first.fetch(:group)
      assert_equal pr_first.fetch(:group), pr_second.fetch(:group)
      refute_equal pr_first.fetch(:group), other_pr.fetch(:group)
      assert_equal true, pr_first.fetch(:cancel_in_progress)
      assert_equal true, pr_second.fetch(:cancel_in_progress)

      # Pushes to main share one workflow-scoped main group with cancel-in-progress: false.
      main_first = evaluate_workflow_concurrency(
        concurrency,
        workflow: workflow_name,
        event_name: "push",
        ref: "refs/heads/main",
        pr_number: nil,
        run_id: "48880001"
      )
      main_second = evaluate_workflow_concurrency(
        concurrency,
        workflow: workflow_name,
        event_name: "push",
        ref: "refs/heads/main",
        pr_number: nil,
        run_id: "48880002"
      )
      assert_equal "#{workflow_name}-main", main_first.fetch(:group)
      assert_equal main_first.fetch(:group), main_second.fetch(:group)
      assert_equal false, main_first.fetch(:cancel_in_progress)
      assert_equal false, main_second.fetch(:cancel_in_progress)

      # Manual dispatches (even against refs/heads/main) and non-main pushes stay isolated by run_id.
      isolated_runs = [
        evaluate_workflow_concurrency(
          concurrency,
          workflow: workflow_name,
          event_name: "workflow_dispatch",
          ref: "refs/heads/main",
          pr_number: nil,
          run_id: "48880004"
        ),
        evaluate_workflow_concurrency(
          concurrency,
          workflow: workflow_name,
          event_name: "workflow_dispatch",
          ref: "refs/heads/main",
          pr_number: nil,
          run_id: "48880005"
        ),
        evaluate_workflow_concurrency(
          concurrency,
          workflow: workflow_name,
          event_name: "push",
          ref: "refs/tags/v0.2.12",
          pr_number: nil,
          run_id: "48880006"
        ),
        evaluate_workflow_concurrency(
          concurrency,
          workflow: workflow_name,
          event_name: "push",
          ref: "refs/heads/release/0.2.12",
          pr_number: nil,
          run_id: "48880007"
        ),
      ]
      isolated_groups = isolated_runs.map { |entry| entry.fetch(:group) }
      assert_equal [
        "#{workflow_name}-48880004",
        "#{workflow_name}-48880005",
        "#{workflow_name}-48880006",
        "#{workflow_name}-48880007",
      ], isolated_groups
      isolated_runs.each do |entry|
        refute_equal "#{workflow_name}-main", entry.fetch(:group)
        assert_equal false, entry.fetch(:cancel_in_progress)
      end
    end
  end

  def test_main_concurrency_queue_probe_keeps_one_running_and_one_pending_newest_run
    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    version_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/version-references.yml")
    coverage_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/coverage.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    version_yaml = load_yaml_with_aliases(File.read(version_wf_path, encoding: "UTF-8"))
    coverage_yaml = load_yaml_with_aliases(File.read(coverage_wf_path, encoding: "UTF-8"))

    [[ci_yaml, "CI"], [version_yaml, "Version references"], [coverage_yaml, "Coverage"]].each do |workflow, workflow_name|
      concurrency = workflow.fetch("concurrency")
      queue = {}
      canceled = []

      enqueue = lambda do |run_id:, event_name:, ref:, pr_number: nil|
        spec = evaluate_workflow_concurrency(
          concurrency,
          workflow: workflow_name,
          event_name: event_name,
          ref: ref,
          pr_number: pr_number,
          run_id: run_id
        )
        slot = (queue[spec.fetch(:group)] ||= { running: nil, pending: nil })
        if slot[:running].nil?
          slot[:running] = run_id
        elsif spec.fetch(:cancel_in_progress)
          canceled << slot[:pending] if slot[:pending]
          canceled << slot[:running]
          slot[:pending] = nil
          slot[:running] = run_id
        else
          canceled << slot[:pending] if slot[:pending]
          slot[:pending] = run_id
        end
      end

      complete_running = lambda do |group|
        slot = queue.fetch(group)
        slot[:running] = slot[:pending]
        slot[:pending] = nil
      end

      main_group = "#{workflow_name}-main"

      # Two quick merges to main produce one running run and one pending run, with zero cancellations.
      enqueue.call(run_id: "merge-1", event_name: "push", ref: "refs/heads/main")
      enqueue.call(run_id: "merge-2", event_name: "push", ref: "refs/heads/main")
      assert_equal({ running: "merge-1", pending: "merge-2" }, queue.fetch(main_group))
      assert_empty canceled

      # A third quick merge supersedes the older pending main run without canceling merge-1 mid-run.
      enqueue.call(run_id: "merge-3", event_name: "push", ref: "refs/heads/main")
      assert_equal({ running: "merge-1", pending: "merge-3" }, queue.fetch(main_group))
      assert_equal ["merge-2"], canceled

      # Meanwhile, a pull request run is never queued behind main, and a newer PR push cancels its own older run.
      enqueue.call(run_id: "pr-264-a", event_name: "pull_request", ref: "refs/pull/264/merge", pr_number: 264)
      assert_equal({ running: "pr-264-a", pending: nil }, queue.fetch("#{workflow_name}-pr-264"))
      enqueue.call(run_id: "pr-264-b", event_name: "pull_request", ref: "refs/pull/264/merge", pr_number: 264)
      assert_equal({ running: "pr-264-b", pending: nil }, queue.fetch("#{workflow_name}-pr-264"))
      assert_equal ["merge-2", "pr-264-a"], canceled

      # A manual workflow_dispatch on main runs in its own isolated group without disturbing main.
      enqueue.call(run_id: "dispatch-1", event_name: "workflow_dispatch", ref: "refs/heads/main")
      assert_equal({ running: "dispatch-1", pending: nil }, queue.fetch("#{workflow_name}-dispatch-1"))
      assert_equal({ running: "merge-1", pending: "merge-3" }, queue.fetch(main_group))

      # When merge-1 finishes, merge-3 (newest main) starts and runs to completion.
      complete_running.call(main_group)
      assert_equal({ running: "merge-3", pending: nil }, queue.fetch(main_group))
    end
  end

  def test_forced_selector_failure_or_empty_output_runs_every_required_check_in_full
    # 1. Force the real selector subprocess to fail (empty EVENT_NAME) and verify it exits non-zero with empty output.
    stdout, stderr, status = Open3.capture3({ "EVENT_NAME" => "" }, RbConfig.ruby, SCRIPT, "github-output")
    refute status.success?, "expected empty EVENT_NAME to force selector failure"
    assert_equal "", stdout
    assert_includes stderr, "event_name must not be empty"

    failed_selector_outputs = parse_github_output(stdout)
    assert_empty failed_selector_outputs

    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    compute_jobs = ci_yaml.fetch("jobs").select do |_job_id, job|
      needs = Array(job["needs"])
      needs.include?("changes")
    end
    assert_equal 24, compute_jobs.size

    required_jobs = compute_jobs.values.select { |job| REQUIRED_MAIN_STATUS_CHECKS.include?(job["name"]) }
    assert_equal REQUIRED_MAIN_STATUS_CHECKS.sort, required_jobs.map { |job| job["name"] }.sort

    # 2. Selector job fails (result == 'failure', empty outputs): every required check and compute job runs in full.
    compute_jobs.each do |job_id, job|
      should_run = evaluate_compute_job_if(
        job,
        changes_result: "failure",
        changes_outputs: failed_selector_outputs,
        first_runner_result: "success",
        workflow_cancelled: false
      )
      assert_equal true, should_run, "job #{job_id} (#{job["name"]}) must run in full when selector fails"
    end

    # 3. Selector job exits 0 but prints nothing (result == 'success', empty outputs): every check runs in full.
    compute_jobs.each do |job_id, job|
      should_run = evaluate_compute_job_if(
        job,
        changes_result: "success",
        changes_outputs: {},
        first_runner_result: "success",
        workflow_cancelled: false
      )
      assert_equal true, should_run, "job #{job_id} (#{job["name"]}) must run in full when selector prints nothing"
    end

    # 4. Partial selector output (e.g. only `spec=false`, the other seven missing, or 7-of-8 outputs,
    #    or even `spec=false` + `complete=true` with a missing group): every compute job runs in full,
    #    including `spec`, `spec-floor` and `aarch64`.
    partial_step_cases = [
      { "spec" => "false" },
      CiChanges::GROUPS.reject { |group| group == "tls" }.each_with_object({}) { |group, map| map[group] = "false" },
      { "spec" => "false", "complete" => "true" },
      CiChanges::GROUPS.each_with_object({}) { |group, map| map[group] = "false" }.merge("tls" => "", "complete" => "true"),
      CiChanges::GROUPS.each_with_object({}) { |group, map| map[group] = "false" }.merge("tls" => "invalid", "complete" => "true"),
    ]
    partial_step_cases.each do |partial_step_outputs|
      evaluated_changes_outputs = evaluate_changes_job_outputs(ci_yaml, partial_step_outputs)
      assert_equal "false", evaluated_changes_outputs.fetch("complete"),
                   "expected changes.outputs.complete to be 'false' for partial step outputs #{partial_step_outputs.inspect}"

      compute_jobs.each do |job_id, job|
        should_run = evaluate_compute_job_if(
          job,
          changes_result: "success",
          changes_outputs: evaluated_changes_outputs,
          first_runner_result: "success",
          workflow_cancelled: false
        )
        assert_equal true, should_run,
                     "job #{job_id} (#{job["name"]}) must run in full on partial output #{partial_step_outputs.inspect}"
      end
    end

    # Prove that `evaluate_changes_job_outputs` evaluates the workflow's real boolean operators
    # rather than reconstructing completeness independently: mutating the first `&&` to `||` in memory
    # lets `{"spec" => "false", "complete" => "true"}` evaluate true, whereas the workflow's real expression evaluates false.
    real_complete_expr = ci_yaml.fetch("jobs").fetch("changes").fetch("outputs").fetch("complete").to_s
    mutated_or_expr = real_complete_expr.sub("&&", "||")
    refute_equal real_complete_expr, mutated_or_expr
    assert_equal false, evaluate_github_boolean_expression(
      real_complete_expr,
      step_outputs: { "spec" => "false", "complete" => "true" }
    )
    assert_equal true, evaluate_github_boolean_expression(
      mutated_or_expr,
      step_outputs: { "spec" => "false", "complete" => "true" }
    )

    # Also check direct job-output evaluation when `needs.changes.outputs` has only `{"spec" => "false"}`.
    compute_jobs.each do |job_id, job|
      should_run = evaluate_compute_job_if(
        job,
        changes_result: "success",
        changes_outputs: { "spec" => "false" },
        first_runner_result: "success",
        workflow_cancelled: false
      )
      assert_equal true, should_run,
                   "job #{job_id} (#{job["name"]}) must run in full when complete!=true even if its own output is false"
    end

    # 5. Intentional docs-only selection (result == 'success', all 8 groups explicitly 'false' + complete == 'true'): every compute job skips.
    docs_stdout, _docs_stderr, docs_status = Open3.capture3(RbConfig.ruby, SCRIPT, "paths", "README.md")
    assert docs_status.success?
    docs_step_outputs = parse_github_output(docs_stdout)
    assert_equal (CiChanges::GROUPS + ["complete"]).sort, docs_step_outputs.keys.sort
    assert_equal "true", docs_step_outputs.fetch("complete")
    docs_outputs = evaluate_changes_job_outputs(ci_yaml, docs_step_outputs)
    assert_equal "true", docs_outputs.fetch("complete")

    compute_jobs.each do |job_id, job|
      should_run = evaluate_compute_job_if(
        job,
        changes_result: "success",
        changes_outputs: docs_outputs,
        first_runner_result: "skipped",
        workflow_cancelled: false
      )
      assert_equal false, should_run, "job #{job_id} (#{job["name"]}) should skip on complete explicit false output"
    end

    # 6. Canceled workflow never starts downstream compute jobs, even if selector failed.
    compute_jobs.each do |job_id, job|
      should_run = evaluate_compute_job_if(
        job,
        changes_result: "failure",
        changes_outputs: {},
        first_runner_result: "cancelled",
        workflow_cancelled: true
      )
      assert_equal false, should_run, "job #{job_id} must not start after workflow cancellation"
    end

    # 7. If constant-time-first-runner fails while constant_time is enabled, constant-time verdict still runs to fail.
    constant_time_job = compute_jobs.fetch("constant-time")
    complete_ct_outputs = CiChanges::GROUPS.each_with_object({}) { |group, map| map[group] = "false" }
    complete_ct_outputs["constant_time"] = "true"
    complete_ct_outputs["complete"] = "true"
    assert_equal true, evaluate_compute_job_if(
      constant_time_job,
      changes_result: "success",
      changes_outputs: complete_ct_outputs,
      first_runner_result: "failure",
      workflow_cancelled: false
    )
  end

  def test_ci_workflows_preserve_required_check_names_concurrency_and_sha_pins
    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    version_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/version-references.yml")
    coverage_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/coverage.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    version_yaml = load_yaml_with_aliases(File.read(version_wf_path, encoding: "UTF-8"))
    coverage_yaml = load_yaml_with_aliases(File.read(coverage_wf_path, encoding: "UTF-8"))

    [ci_yaml, version_yaml, coverage_yaml].each do |workflow|
      concurrency = workflow.fetch("concurrency")
      assert_includes concurrency.fetch("group"), "github.workflow"
      assert_equal "${{ github.event_name == 'pull_request' }}", concurrency.fetch("cancel-in-progress")
    end

    jobs_by_name = {}
    ci_yaml.fetch("jobs").each_value do |job|
      jobs_by_name[job["name"]] = job if job["name"]
    end

    REQUIRED_MAIN_STATUS_CHECKS.each do |required_name|
      job = jobs_by_name[required_name]
      refute_nil job, "missing required status check job #{required_name.inspect} in ci.yml"
      assert_nil job["strategy"], "required status check #{required_name.inspect} must not use strategy.matrix"
      refute_includes required_name, "${{"
    end

    changes_outputs = ci_yaml.fetch("jobs").fetch("changes").fetch("outputs").keys.sort
    assert_equal (CiChanges::GROUPS + ["complete"]).sort, changes_outputs

    select_step = ci_yaml.fetch("jobs").fetch("changes").fetch("steps").find { |step| step["id"] == "select" }
    refute_nil select_step
    select_env = select_step.fetch("env")
    assert_equal "${{ github.event.pull_request.base.sha }}", select_env.fetch("BASE_SHA")
    assert_equal "${{ github.event.pull_request.head.sha }}", select_env.fetch("HEAD_SHA")
    assert_equal "${{ github.sha }}", select_env.fetch("MERGE_SHA")

    [ci_path, version_wf_path, coverage_wf_path].each do |workflow_path|
      File.read(workflow_path, encoding: "UTF-8").each_line.with_index(1) do |line, line_number|
        next unless line.match?(/^\s*-?\s*uses:\s*/)

        assert_match(/@[0-9a-f]{40}\b/, line, "#{workflow_path}:#{line_number} must pin action by 40-char SHA")
      end
    end
  end

  private

  def load_yaml_with_aliases(text)
    YAML.safe_load(text, aliases: true)
  rescue ArgumentError
    YAML.safe_load(text, [], [], true)
  end

  def parse_github_output(text)
    text.lines.each_with_object({}) do |line, result|
      stripped = line.strip
      next if stripped.empty?

      key, value = stripped.split("=", 2)
      result[key] = value
    end
  end

  def evaluate_workflow_concurrency(concurrency, workflow:, event_name:, ref:, pr_number:, run_id:)
    github_context = {
      "github.workflow" => workflow.to_s,
      "github.event_name" => event_name.to_s,
      "github.ref" => ref.to_s,
      "github.event.pull_request.number" => pr_number.nil? ? "" : pr_number.to_s,
      "github.run_id" => run_id.to_s,
    }

    group = evaluate_github_template(concurrency.fetch("group").to_s, github: github_context)
    cancel = evaluate_github_boolean_expression(concurrency.fetch("cancel-in-progress").to_s, github: github_context)
    {
      group: group,
      cancel_in_progress: cancel,
    }
  end

  def evaluate_github_template(template, github: {})
    template.gsub(/\$\{\{(.*?)\}\}/m) do
      value = evaluate_github_expression(Regexp.last_match(1), github: github)
      value.nil? ? "" : value.to_s
    end
  end

  # Evaluates `jobs.changes.outputs` in ci.yml by executing each declared GitHub Actions
  # output expression directly against `steps.select.outputs`.
  def evaluate_changes_job_outputs(ci_yaml, step_outputs)
    declared_outputs = ci_yaml.fetch("jobs").fetch("changes").fetch("outputs")
    result = {}
    CiChanges::GROUPS.each do |group|
      raw_expr = declared_outputs.fetch(group).to_s.strip
      assert_equal "${{ steps.select.outputs.#{group} }}", raw_expr
      result[group] = step_outputs.fetch(group, "").to_s
    end

    complete_expr = declared_outputs.fetch("complete").to_s.strip
    complete_bool = evaluate_github_boolean_expression(complete_expr, step_outputs: step_outputs)
    result["complete"] = complete_bool ? "true" : "false"
    result
  end

  # Evaluates a ci.yml compute job's `if:` under GitHub Actions' job-condition rules,
  # including GitHub's implicit `success()` gate whenever no status function is present.
  def evaluate_compute_job_if(job, changes_result:, changes_outputs:, first_runner_result:, workflow_cancelled:)
    raw_if = job.fetch("if").to_s.strip
    needs = Array(job["needs"])

    has_status_function = raw_if.match?(/\b(?:always|cancelled|success|failure)\(\)/)
    unless has_status_function
      return false if workflow_cancelled
      return false unless changes_result == "success"
      return false if needs.include?("constant-time-first-runner") && first_runner_result != "success"
    end

    all_needs_succeeded = changes_result == "success" &&
                          (!needs.include?("constant-time-first-runner") || first_runner_result == "success")
    any_need_failed = changes_result == "failure" ||
                      (needs.include?("constant-time-first-runner") && first_runner_result == "failure")

    evaluate_github_boolean_expression(
      raw_if,
      changes_result: changes_result,
      changes_outputs: changes_outputs,
      first_runner_result: first_runner_result,
      functions: {
        "always" => true,
        "cancelled" => workflow_cancelled,
        "success" => !workflow_cancelled && all_needs_succeeded,
        "failure" => !workflow_cancelled && any_need_failed,
      }
    )
  end

  # Recursive-descent evaluator for GitHub Actions expressions (`${{ ... }}`),
  # preserving operator precedence (`()` > `!` > `==`/`!=` > `&&` > `||`) and
  # returning the boolean truthiness of the result.
  def evaluate_github_boolean_expression(raw_expression, step_outputs: {}, changes_result: "", changes_outputs: {}, first_runner_result: "", functions: {}, github: {})
    value = evaluate_github_expression(
      raw_expression,
      step_outputs: step_outputs,
      changes_result: changes_result,
      changes_outputs: changes_outputs,
      first_runner_result: first_runner_result,
      functions: functions,
      github: github
    )
    !(value == false || value.nil? || value == "" || value == 0)
  end

  def evaluate_github_expression(raw_expression, step_outputs: {}, changes_result: "", changes_outputs: {}, first_runner_result: "", functions: {}, github: {})
    stripped = raw_expression.to_s.strip
    if stripped.start_with?("${{")
      raise "unclosed ${{ in #{raw_expression.inspect}" unless stripped.end_with?("}}")

      stripped = stripped[3...-2].strip
    end

    tokens = tokenize_github_expression(stripped)
    index = 0

    resolve_identifier = lambda do |identifier|
      if identifier.start_with?("steps.select.outputs.")
        key = identifier.sub("steps.select.outputs.", "")
        step_outputs.fetch(key, "").to_s
      elsif identifier == "needs.changes.result"
        changes_result.to_s
      elsif identifier == "needs.constant-time-first-runner.result"
        first_runner_result.to_s
      elsif identifier.start_with?("needs.changes.outputs.")
        key = identifier.sub("needs.changes.outputs.", "")
        changes_outputs.fetch(key, "").to_s
      elsif github.key?(identifier)
        github.fetch(identifier)
      elsif identifier == "true"
        true
      elsif identifier == "false"
        false
      else
        raise "unsupported GitHub Actions identifier #{identifier.inspect} in #{raw_expression.inspect}"
      end
    end

    truthy = lambda do |value|
      !(value == false || value.nil? || value == "" || value == 0)
    end

    parse_or = nil
    parse_primary = lambda do
      token = tokens[index]
      raise "unexpected end of expression in #{raw_expression.inspect}" unless token

      case token[0]
      when :lparen
        index += 1
        value = parse_or.call
        closing = tokens[index]
        raise "expected ')' in #{raw_expression.inspect}" unless closing && closing[0] == :rparen

        index += 1
        value
      when :string
        index += 1
        token[1]
      when :ident
        name = token[1]
        index += 1
        if tokens[index] && tokens[index][0] == :lparen
          index += 1
          args = []
          unless tokens[index] && tokens[index][0] == :rparen
            loop do
              args << parse_or.call
              break unless tokens[index] && tokens[index][0] == :comma

              index += 1
            end
          end
          closing = tokens[index]
          raise "expected ')' after #{name}(...) in #{raw_expression.inspect}" unless closing && closing[0] == :rparen

          index += 1
          if name == "format"
            raise "format() requires a format string in #{raw_expression.inspect}" if args.empty?

            pattern = args[0].to_s
            pattern.gsub(/\{(\d+)\}/) do
              arg_index = Regexp.last_match(1).to_i + 1
              raise "format() argument index out of bounds in #{raw_expression.inspect}" if arg_index >= args.length

              args[arg_index].to_s
            end
          elsif args.empty? && functions.key?(name)
            functions.fetch(name)
          else
            raise "unsupported function #{name}(...) in #{raw_expression.inspect}"
          end
        else
          resolve_identifier.call(name)
        end
      else
        raise "unexpected token #{token.inspect} in #{raw_expression.inspect}"
      end
    end

    parse_unary = lambda do
      if tokens[index] && tokens[index][0] == :not
        index += 1
        !truthy.call(parse_unary.call)
      else
        parse_primary.call
      end
    end

    parse_equality = lambda do
      left = parse_unary.call
      while tokens[index] && %i[eq neq].include?(tokens[index][0])
        operator = tokens[index][0]
        index += 1
        right = parse_unary.call
        equal = left.to_s.casecmp(right.to_s).zero? && left.class == right.class
        left = operator == :eq ? equal : !equal
      end
      left
    end

    parse_and = lambda do
      left = parse_equality.call
      while tokens[index] && tokens[index][0] == :and
        index += 1
        right = parse_equality.call
        left = truthy.call(left) ? right : left
      end
      left
    end

    parse_or = lambda do
      left = parse_and.call
      while tokens[index] && tokens[index][0] == :or
        index += 1
        right = parse_and.call
        left = truthy.call(left) ? left : right
      end
      left
    end

    final_value = parse_or.call
    if index != tokens.size
      raise "unconsumed trailing token #{tokens[index].inspect} in #{raw_expression.inspect}"
    end

    final_value
  end

  def tokenize_github_expression(text)
    tokens = []
    position = 0
    while position < text.length
      case text[position]
      when " ", "\t", "\n", "\r"
        position += 1
      when "("
        tokens << [:lparen]
        position += 1
      when ")"
        tokens << [:rparen]
        position += 1
      when ","
        tokens << [:comma]
        position += 1
      when "'"
        position += 1
        literal = +""
        while position < text.length
          if text[position] == "'" && text[position + 1] == "'"
            literal << "'"
            position += 2
          elsif text[position] == "'"
            break
          else
            literal << text[position]
            position += 1
          end
        end
        raise "unterminated string literal in #{text.inspect}" unless text[position] == "'"

        position += 1
        tokens << [:string, literal]
      else
        if text[position, 2] == "&&"
          tokens << [:and]
          position += 2
        elsif text[position, 2] == "||"
          tokens << [:or]
          position += 2
        elsif text[position, 2] == "=="
          tokens << [:eq]
          position += 2
        elsif text[position, 2] == "!="
          tokens << [:neq]
          position += 2
        elsif text[position] == "!"
          tokens << [:not]
          position += 1
        elsif (ident_match = /\A[A-Za-z_][A-Za-z0-9_.-]*/.match(text[position..-1]))
          tokens << [:ident, ident_match[0]]
          position += ident_match[0].length
        else
          raise "unrecognized character #{text[position].inspect} at offset #{position} in #{text.inspect}"
        end
      end
    end
    tokens
  end

  def enabled_groups(selection)
    CiChanges::GROUPS.select { |group| selection.fetch(group) }
  end

  def git(dir, *args)
    output, status = Open3.capture2e("git", "-C", dir, *args)
    assert status.success?, "git #{args.join(" ")} failed: #{output}"
  end

  def git_rev_parse(dir, rev)
    output, status = Open3.capture2("git", "-C", dir, "rev-parse", rev)
    assert status.success?
    output.strip
  end
end
