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

  def test_docs_and_version_references_changes_enable_no_compute_groups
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

      # Also test the CLI subprocess end-to-end by copying the script into the fixture repo.
      FileUtils.mkdir_p(File.join(dir, "scripts"))
      FileUtils.cp(SCRIPT, File.join(dir, "scripts/ci_changes.rb"))
      env = {
        "EVENT_NAME" => "pull_request",
        "HEAD_REF" => "feature/tls-only",
        "BASE_SHA" => base_sha,
        "HEAD_SHA" => head_sha,
      }
      stdout, _stderr, status = Open3.capture3(env, RbConfig.ruby, File.join(dir, "scripts/ci_changes.rb"), "github-output")
      assert status.success?
      parsed = stdout.lines.map { |line| line.strip.split("=", 2) }.to_h
      assert_equal "true", parsed["spec"]
      assert_equal "true", parsed["tls"]
      assert_equal "false", parsed["rsa"]
      assert_equal "false", parsed["constant_time"]
      assert_equal "false", parsed["certificates"]
    end
  end

  def test_ci_workflows_preserve_required_check_names_concurrency_and_sha_pins
    ci_path = File.join(REPOSITORY_ROOT, ".github/workflows/ci.yml")
    version_wf_path = File.join(REPOSITORY_ROOT, ".github/workflows/version-references.yml")
    ci_yaml = load_yaml_with_aliases(File.read(ci_path, encoding: "UTF-8"))
    version_yaml = load_yaml_with_aliases(File.read(version_wf_path, encoding: "UTF-8"))

    [ci_yaml, version_yaml].each do |workflow|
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
    assert_equal CiChanges::GROUPS.sort, changes_outputs

    [ci_path, version_wf_path].each do |workflow_path|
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
