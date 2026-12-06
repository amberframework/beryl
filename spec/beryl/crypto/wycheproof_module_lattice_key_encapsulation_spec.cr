require "../../spec_helper"

# Wycheproof's ML-KEM-768 and ML-KEM-1024 files (C2SP/wycheproof
# `testvectors_v1`): key
# generation from a seed, encapsulation (with keys that fail the modulus
# check), decapsulation from a seed (with the strcmp and implicit-rejection
# cases), and decapsulation from the expanded key. A valid case must give
# the expected keys, ciphertext and secret; an invalid one must raise a
# `Beryl::Crypto::Error`.
private def mlkem_test_groups(file_name : String, parameter_set : String) : Array(Wycheproof::MlKemTestGroup)
  test_file = Wycheproof::TestFile(Wycheproof::MlKemTestGroup).from_json(VectorFile.read("wycheproof/#{file_name}"))
  list_of_groups = test_file.list_of_test_groups.select { |test_group| test_group.parameter_set == parameter_set }
  list_of_groups.sum(&.list_of_tests.size).should eq(test_file.number_of_tests)
  list_of_groups
end

# Splits a Wycheproof seed into d and z; a seed of the wrong length gives
# halves that `from_seed` refuses.
private def seeds_of(test : Wycheproof::MlKemTest) : {Bytes, Bytes}
  seed = test.seed.hexbytes
  d_bytesize = Math.min(seed.size, Beryl::Crypto::V1::MLKEM768::SEED_SIZE)
  {seed[0, d_bytesize], seed[d_bytesize, seed.size - d_bytesize]}
end

private def expect_case(file_name : String, parameter_set : String, test : Wycheproof::MlKemTest, &) : Nil
  case test.result
  when "valid"
    yield
  when "invalid"
    expect_raises(Beryl::Crypto::Error) { yield }
  else
    fail "#{file_name} tcId #{test.test_case_id}: a result of #{test.result} has no decision here"
  end
  VectorCaseCount.record_in_group(parameter_set, "Wycheproof", file_name)
rescue failure : Spec::AssertionFailed
  fail "#{file_name} tcId #{test.test_case_id} (#{test.comment}, #{test.list_of_flags.join(", ")}): #{failure.message}"
end

{% for size in [768, 1024] %}
  {% parameter_set = "ML-KEM-#{size}" %}
  describe "Wycheproof #{{{ parameter_set }}} vectors" do
    it "passes every case of mlkem_{{ size.id }}_keygen_seed_test.json" do
      mlkem_test_groups("mlkem_{{ size.id }}_keygen_seed_test.json", {{ parameter_set }}).each do |test_group|
        test_group.list_of_tests.each do |test|
          expect_case("mlkem_{{ size.id }}_keygen_seed_test.json", {{ parameter_set }}, test) do
            d, z = seeds_of(test)
            key = Beryl::Crypto::V1::MLKEM{{ size.id }}::DecapsulationKey.from_seed(d, z)
            key.encapsulation_key.to_slice.hexstring.should eq(test.encapsulation_key)
            key.to_slice.hexstring.should eq(test.decapsulation_key)
          end
        end
      end
    end

    it "passes every case of mlkem_{{ size.id }}_test.json" do
      mlkem_test_groups("mlkem_{{ size.id }}_test.json", {{ parameter_set }}).each do |test_group|
        test_group.list_of_tests.each do |test|
          expect_case("mlkem_{{ size.id }}_test.json", {{ parameter_set }}, test) do
            d, z = seeds_of(test)
            key = Beryl::Crypto::V1::MLKEM{{ size.id }}::DecapsulationKey.from_seed(d, z)
            key.encapsulation_key.to_slice.hexstring.should eq(test.encapsulation_key)
            key.decapsulate(test.ciphertext.hexbytes).hexstring.should eq(test.shared_secret)
          end
        end
      end
    end

    it "passes every case of mlkem_{{ size.id }}_encaps_test.json" do
      mlkem_test_groups("mlkem_{{ size.id }}_encaps_test.json", {{ parameter_set }}).each do |test_group|
        test_group.list_of_tests.each do |test|
          expect_case("mlkem_{{ size.id }}_encaps_test.json", {{ parameter_set }}, test) do
            encapsulation = Beryl::Crypto::V1::MLKEM{{ size.id }}::EncapsulationKey.new(test.encapsulation_key.hexbytes).encapsulate(test.message.hexbytes)
            encapsulation.ciphertext.hexstring.should eq(test.ciphertext)
            encapsulation.shared_secret.hexstring.should eq(test.shared_secret)
          end
        end
      end
    end

    it "passes every case of mlkem_{{ size.id }}_semi_expanded_decaps_test.json" do
      mlkem_test_groups("mlkem_{{ size.id }}_semi_expanded_decaps_test.json", {{ parameter_set }}).each do |test_group|
        test_group.list_of_tests.each do |test|
          expect_case("mlkem_{{ size.id }}_semi_expanded_decaps_test.json", {{ parameter_set }}, test) do
            key = Beryl::Crypto::V1::MLKEM{{ size.id }}::DecapsulationKey.new(test.decapsulation_key.hexbytes)
            key.decapsulate(test.ciphertext.hexbytes).hexstring.should eq(test.shared_secret)
          end
        end
      end
    end
  end
{% end %}
