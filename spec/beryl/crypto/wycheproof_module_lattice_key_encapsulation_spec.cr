require "../../spec_helper"

# Wycheproof's ML-KEM-768 files (C2SP/wycheproof `testvectors_v1`): key
# generation from a seed, encapsulation (with keys that fail the modulus
# check), decapsulation from a seed (with the strcmp and implicit-rejection
# cases), and decapsulation from the 2,400-byte key. A valid case must give
# the expected keys, ciphertext and secret; an invalid one must raise a
# `Beryl::Crypto::Error`.
private alias MLKEM768 = Beryl::Crypto::V1::MLKEM768

private def mlkem_test_groups(file_name : String) : Array(Wycheproof::MlKemTestGroup)
  test_file = Wycheproof::TestFile(Wycheproof::MlKemTestGroup).from_json(VectorFile.read("wycheproof/#{file_name}"))
  list_of_groups = test_file.list_of_test_groups.select { |test_group| test_group.parameter_set == "ML-KEM-768" }
  list_of_groups.sum(&.list_of_tests.size).should eq(test_file.number_of_tests)
  list_of_groups
end

# Splits a Wycheproof seed into d and z; a seed of the wrong length gives
# halves that `from_seed` refuses.
private def seeds_of(test : Wycheproof::MlKemTest) : {Bytes, Bytes}
  seed = test.seed.hexbytes
  d_bytesize = Math.min(seed.size, MLKEM768::SEED_SIZE)
  {seed[0, d_bytesize], seed[d_bytesize, seed.size - d_bytesize]}
end

private def expect_case(file_name : String, test : Wycheproof::MlKemTest, &) : Nil
  case test.result
  when "valid"
    yield
  when "invalid"
    expect_raises(Beryl::Crypto::Error) { yield }
  else
    fail "#{file_name} tcId #{test.test_case_id}: a result of #{test.result} has no decision here"
  end
  VectorCaseCount.record_in_group("ML-KEM-768", "Wycheproof", file_name)
rescue failure : Spec::AssertionFailed
  fail "#{file_name} tcId #{test.test_case_id} (#{test.comment}, #{test.list_of_flags.join(", ")}): #{failure.message}"
end

describe "Wycheproof ML-KEM-768 vectors" do
  it "passes every case of mlkem_768_keygen_seed_test.json" do
    mlkem_test_groups("mlkem_768_keygen_seed_test.json").each do |test_group|
      test_group.list_of_tests.each do |test|
        expect_case("mlkem_768_keygen_seed_test.json", test) do
          d, z = seeds_of(test)
          key = MLKEM768::DecapsulationKey.from_seed(d, z)
          key.encapsulation_key.to_slice.hexstring.should eq(test.encapsulation_key)
          key.to_slice.hexstring.should eq(test.decapsulation_key)
        end
      end
    end
  end

  it "passes every case of mlkem_768_test.json" do
    mlkem_test_groups("mlkem_768_test.json").each do |test_group|
      test_group.list_of_tests.each do |test|
        expect_case("mlkem_768_test.json", test) do
          d, z = seeds_of(test)
          key = MLKEM768::DecapsulationKey.from_seed(d, z)
          key.encapsulation_key.to_slice.hexstring.should eq(test.encapsulation_key)
          key.decapsulate(test.ciphertext.hexbytes).hexstring.should eq(test.shared_secret)
        end
      end
    end
  end

  it "passes every case of mlkem_768_encaps_test.json" do
    mlkem_test_groups("mlkem_768_encaps_test.json").each do |test_group|
      test_group.list_of_tests.each do |test|
        expect_case("mlkem_768_encaps_test.json", test) do
          encapsulation = MLKEM768::EncapsulationKey.new(test.encapsulation_key.hexbytes).encapsulate(test.message.hexbytes)
          encapsulation.ciphertext.hexstring.should eq(test.ciphertext)
          encapsulation.shared_secret.hexstring.should eq(test.shared_secret)
        end
      end
    end
  end

  it "passes every case of mlkem_768_semi_expanded_decaps_test.json" do
    mlkem_test_groups("mlkem_768_semi_expanded_decaps_test.json").each do |test_group|
      test_group.list_of_tests.each do |test|
        expect_case("mlkem_768_semi_expanded_decaps_test.json", test) do
          key = MLKEM768::DecapsulationKey.new(test.decapsulation_key.hexbytes)
          key.decapsulate(test.ciphertext.hexbytes).hexstring.should eq(test.shared_secret)
        end
      end
    end
  end
end
