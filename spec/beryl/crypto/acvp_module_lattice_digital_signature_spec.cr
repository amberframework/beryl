require "../../spec_helper"
require "../../support/module_lattice_digital_signature_vectors"

# NIST ACVP ML-DSA vector sets (usnistgov/ACVP-Server, FIPS 204), for
# ML-DSA-44, ML-DSA-65 and ML-DSA-87: every keyGen case, and every sigGen
# and sigVer case of pure ML-DSA: the external interface with a context,
# the internal interface on M′, and the internal interface on μ. The
# HashML-DSA ("preHash") groups are counted and skipped, since Beryl does
# not provide HashML-DSA.

private ZERO_RANDOMNESS = Bytes.new(32)

private def expected_results_of(directory : String) : Hash({Int32, Int32}, Acvp::MlDsaExpectedTest)
  expected_set = Acvp::VectorSet(Acvp::MlDsaExpectedGroup).from_json(VectorFile.read("nist-acvp/#{directory}/expectedResults.json"))
  expected_by_case = Hash({Int32, Int32}, Acvp::MlDsaExpectedTest).new
  expected_set.list_of_test_groups.each do |test_group|
    test_group.list_of_tests.each { |test| expected_by_case[{test_group.test_group_id, test.test_case_id}] = test }
  end
  expected_by_case
end

private def prompt_groups_of(directory : String, parameter_set : String) : Array(Acvp::MlDsaPromptGroup)
  prompt_set = Acvp::VectorSet(Acvp::MlDsaPromptGroup).from_json(VectorFile.read("nist-acvp/#{directory}/prompt.json"))
  prompt_set.list_of_test_groups.select { |test_group| test_group.parameter_set == parameter_set }
end

# Runs one case, naming its vector set, test group and test case when it
# fails.
private def check_case(directory : String, test_group : Acvp::MlDsaPromptGroup, test : Acvp::MlDsaPromptTest, &) : Nil
  yield
rescue failure : Spec::AssertionFailed
  fail "#{directory} tgId #{test_group.test_group_id} tcId #{test.test_case_id}: #{failure.message}"
end

{% for size in [44, 65, 87] %}
  {% dsa = "Beryl::Crypto::V1::MLDSA#{size}".id %}
  {% parameter_set = "ML-DSA-#{size}" %}

  describe "NIST ACVP #{{{ parameter_set }}} vectors" do
    it "derives every keyGen case's public and private keys from the seed" do
      expected_by_case = expected_results_of("ML-DSA-keyGen-FIPS204")
      list_of_groups = prompt_groups_of("ML-DSA-keyGen-FIPS204", {{ parameter_set }})
      list_of_groups.should_not be_empty

      list_of_groups.each do |test_group|
        test_group.list_of_tests.each do |test|
          expected = expected_by_case[\{test_group.test_group_id, test.test_case_id}]
          check_case("ML-DSA-keyGen-FIPS204", test_group, test) do
            key = {{ dsa }}::SigningKey.from_seed(test.seed.hexbytes)
            key.verification_key.to_slice.hexstring.should eq(expected.verification_key.downcase)
            key.to_slice.hexstring.should eq(expected.signing_key.downcase)
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "ACVP", "keyGen")
        end
      end
    end

    it "produces every pure sigGen case's signature" do
      expected_by_case = expected_results_of("ML-DSA-sigGen-FIPS204")
      list_of_groups = prompt_groups_of("ML-DSA-sigGen-FIPS204", {{ parameter_set }})
      list_of_groups.reject { |test_group| test_group.pre_hash == "preHash" }.size.should eq(6)

      list_of_groups.each do |test_group|
        next if test_group.pre_hash == "preHash"

        test_group.list_of_tests.each do |test|
          expected = expected_by_case[\{test_group.test_group_id, test.test_case_id}]
          check_case("ML-DSA-sigGen-FIPS204", test_group, test) do
            key = {{ dsa }}::SigningKey.new(test.signing_key.hexbytes)
            randomness = test_group.deterministic? ? ZERO_RANDOMNESS : test.randomness.hexbytes
            signature = if test_group.signature_interface == "external"
                          key.sign_with_randomness_for_vectors(test.message.hexbytes, test.context.hexbytes, randomness)
                        elsif test_group.external_mu?
                          key.sign_message_representative_for_vectors(test.message_representative.hexbytes, randomness)
                        else
                          key.sign_formatted_message_for_vectors(test.message.hexbytes, randomness)
                        end
            signature.hexstring.should eq(expected.signature.downcase)
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "ACVP", "sigGen #{test_group.interface_name}, #{test_group.deterministic? ? "deterministic" : "hedged"}")
        end
      end
    end

    it "accepts and refuses every pure sigVer case as expected" do
      expected_by_case = expected_results_of("ML-DSA-sigVer-FIPS204")
      list_of_groups = prompt_groups_of("ML-DSA-sigVer-FIPS204", {{ parameter_set }})
      list_of_groups.reject { |test_group| test_group.pre_hash == "preHash" }.size.should eq(3)

      list_of_groups.each do |test_group|
        next if test_group.pre_hash == "preHash"

        test_group.list_of_tests.each do |test|
          expected = expected_by_case[\{test_group.test_group_id, test.test_case_id}]
          check_case("ML-DSA-sigVer-FIPS204", test_group, test) do
            key = {{ dsa }}::VerificationKey.new(test.verification_key.hexbytes)
            signature = test.signature.hexbytes
            is_valid = if test_group.signature_interface == "external"
                         key.verify(test.message.hexbytes, signature, test.context.hexbytes)
                       elsif test_group.external_mu?
                         key.verify_message_representative_for_vectors(test.message_representative.hexbytes, signature)
                       else
                         key.verify_formatted_message_for_vectors(test.message.hexbytes, signature)
                       end
            is_valid.should eq(expected.test_passed)
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "ACVP", "sigVer #{test_group.interface_name}")
        end
      end
    end
  end
{% end %}
