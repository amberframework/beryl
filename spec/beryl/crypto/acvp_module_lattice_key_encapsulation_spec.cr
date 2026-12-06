require "../../spec_helper"

# NIST ACVP ML-KEM vector sets (usnistgov/ACVP-Server, FIPS 203): every
# ML-KEM-768 and ML-KEM-1024 case of the keyGen set and of the encapDecap set, which holds
# encapsulation, decapsulation (valid and modified ciphertexts) and the
# encapsulation-key and decapsulation-key checks of FIPS 203 §7.2 and §7.3.
# Returns the expected results of a vector set by test group id and test
# case id.
private def expected_results_of(directory : String) : Hash({Int32, Int32}, Acvp::MlKemExpectedTest)
  expected_set = Acvp::VectorSet(Acvp::MlKemExpectedGroup).from_json(VectorFile.read("nist-acvp/#{directory}/expectedResults.json"))
  expected_by_case = Hash({Int32, Int32}, Acvp::MlKemExpectedTest).new
  expected_set.list_of_test_groups.each do |test_group|
    test_group.list_of_tests.each { |test| expected_by_case[{test_group.test_group_id, test.test_case_id}] = test }
  end
  expected_by_case
end

private def prompt_groups_of(directory : String, parameter_set : String) : Array(Acvp::MlKemPromptGroup)
  prompt_set = Acvp::VectorSet(Acvp::MlKemPromptGroup).from_json(VectorFile.read("nist-acvp/#{directory}/prompt.json"))
  prompt_set.list_of_test_groups.select { |test_group| test_group.parameter_set == parameter_set }
end

# Runs one case, naming its vector set, test group and test case when it
# fails.
private def check_case(directory : String, test_group : Acvp::MlKemPromptGroup, test : Acvp::MlKemPromptTest, &) : Nil
  yield
rescue failure : Spec::AssertionFailed
  fail "#{directory} tgId #{test_group.test_group_id} tcId #{test.test_case_id}: #{failure.message}"
end

# Returns whether reading the key raised no `Beryl::Crypto::Error`.
private def accepted?(&) : Bool
  yield
  true
rescue Beryl::Crypto::Error
  false
end

{% for kem, parameter_set in {Beryl::Crypto::V1::MLKEM768 => "ML-KEM-768", Beryl::Crypto::V1::MLKEM1024 => "ML-KEM-1024"} %}
  describe "NIST ACVP #{{{ parameter_set }}} vectors" do
    it "derives every keyGen case's encapsulation and decapsulation keys from d and z" do
      expected_by_case = expected_results_of("ML-KEM-keyGen-FIPS203")
      list_of_groups = prompt_groups_of("ML-KEM-keyGen-FIPS203", {{ parameter_set }})
      list_of_groups.should_not be_empty

      list_of_groups.each do |test_group|
        test_group.list_of_tests.each do |test|
          expected = expected_by_case[\{test_group.test_group_id, test.test_case_id}]
          check_case("ML-KEM-keyGen-FIPS203", test_group, test) do
            key = {{ kem }}::DecapsulationKey.from_seed(test.d.hexbytes, test.z.hexbytes)
            key.encapsulation_key.to_slice.hexstring.should eq(expected.encapsulation_key.downcase)
            key.to_slice.hexstring.should eq(expected.decapsulation_key.downcase)
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "ACVP", "keyGen #{test_group.test_type}")
        end
      end
    end

    \{"encapsulation", "decapsulation", "encapsulationKeyCheck", "decapsulationKeyCheck"}.each do |function|
      it "passes every encapDecap #{function} case" do
        expected_by_case = expected_results_of("ML-KEM-encapDecap-FIPS203")
        list_of_groups = prompt_groups_of("ML-KEM-encapDecap-FIPS203", {{ parameter_set }}).select { |test_group| test_group.function == function }
        list_of_groups.should_not be_empty

        list_of_groups.each do |test_group|
          test_group.list_of_tests.each do |test|
            expected = expected_by_case[\{test_group.test_group_id, test.test_case_id}]
            check_case("ML-KEM-encapDecap-FIPS203", test_group, test) do
              case function
              when "encapsulation"
                encapsulation = {{ kem }}::EncapsulationKey.new(test.encapsulation_key.hexbytes).encapsulate(test.message.hexbytes)
                encapsulation.ciphertext.hexstring.should eq(expected.ciphertext.downcase)
                encapsulation.shared_secret.hexstring.should eq(expected.shared_secret.downcase)
              when "decapsulation"
                # A modified ciphertext still has an expected secret: J(z ‖ c).
                key = {{ kem }}::DecapsulationKey.new(test.decapsulation_key.hexbytes)
                key.decapsulate(test.ciphertext.hexbytes).hexstring.should eq(expected.shared_secret.downcase)
              when "encapsulationKeyCheck"
                is_accepted = accepted? { {{ kem }}::EncapsulationKey.new(test.encapsulation_key.hexbytes) }
                is_accepted.should eq(expected.test_passed)
              else
                is_accepted = accepted? { {{ kem }}::DecapsulationKey.new(test.decapsulation_key.hexbytes) }
                is_accepted.should eq(expected.test_passed)
              end
            end
            VectorCaseCount.record_in_group({{ parameter_set }}, "ACVP", "encapDecap #{function}")
          end
        end
      end
    end
  end
{% end %}
