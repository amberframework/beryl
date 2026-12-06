require "../../spec_helper"
require "../../support/module_lattice_digital_signature_vectors"

# Wycheproof's ML-DSA files (C2SP/wycheproof `testvectors_v1`) for the
# three parameter sets: verification (signatures with a modified part, a
# hint that HintBitPack never writes, a response at or past the norm
# bound, a wrong length, a context that is too long, public keys of the
# wrong length) and signing from a seed (deterministic unless the case
# gives rnd; cases that take many attempts or sit on a rejection bound;
# cases that give μ alone). A valid case must verify, or give the expected
# signature; an invalid one must fail to verify, or raise a
# `Beryl::Crypto::Error`.

private ZERO_RANDOMNESS = Bytes.new(32)

private def mldsa_test_groups(file_name : String) : Array(Wycheproof::MlDsaTestGroup)
  test_file = Wycheproof::TestFile(Wycheproof::MlDsaTestGroup).from_json(VectorFile.read("wycheproof/#{file_name}"))
  test_file.list_of_test_groups.sum(&.list_of_tests.size).should eq(test_file.number_of_tests)
  test_file.list_of_test_groups
end

private def name_case(file_name : String, test : Wycheproof::MlDsaTest, &) : Nil
  yield
rescue failure : Spec::AssertionFailed
  fail "#{file_name} tcId #{test.test_case_id} (#{test.comment}, #{test.list_of_flags.join(", ")}): #{failure.message}"
end

{% for size in [44, 65, 87] %}
  {% dsa = "Beryl::Crypto::V1::MLDSA#{size}".id %}
  {% parameter_set = "ML-DSA-#{size}" %}

  describe "Wycheproof #{{{ parameter_set }}} vectors" do
    it "decides every case of mldsa_{{ size }}_verify_test.json as the file does" do
      file_name = "mldsa_{{ size }}_verify_test.json"
      mldsa_test_groups(file_name).each do |test_group|
        key = begin
          {{ dsa }}::VerificationKey.new(test_group.verification_key.hexbytes)
        rescue Beryl::Crypto::InvalidPublicKey
          nil
        end
        test_group.list_of_tests.each do |test|
          name_case(file_name, test) do
            message = test.message || fail "a verify case without a message"
            context_hex = test.context
            context = context_hex ? context_hex.hexbytes : Bytes.empty
            is_valid = key ? key.verify(message.hexbytes, test.signature.hexbytes, context) : false
            is_valid.should eq(test.result == "valid")
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "Wycheproof", file_name)
        end
      end
    end

    it "decides every case of mldsa_{{ size }}_sign_seed_test.json as the file does" do
      file_name = "mldsa_{{ size }}_sign_seed_test.json"
      mldsa_test_groups(file_name).each do |test_group|
        key = begin
          {{ dsa }}::SigningKey.from_seed(test_group.seed.hexbytes)
        rescue Beryl::Crypto::Error
          nil
        end
        if key && !test_group.verification_key.empty?
          key.verification_key.to_slice.hexstring.should eq(test_group.verification_key)
        end
        test_group.list_of_tests.each do |test|
          name_case(file_name, test) do
            randomness_hex = test.randomness
            randomness = randomness_hex ? randomness_hex.hexbytes : ZERO_RANDOMNESS
            context_hex = test.context
            context = context_hex ? context_hex.hexbytes : Bytes.empty
            message_hex = test.message
            representative_hex = test.message_representative
            signature = begin
              if key.nil?
                nil
              elsif message_hex
                key.sign_with_randomness_for_vectors(message_hex.hexbytes, context, randomness)
              elsif representative_hex
                key.sign_message_representative_for_vectors(representative_hex.hexbytes, randomness)
              else
                fail "a sign case with neither a message nor μ"
              end
            rescue Beryl::Crypto::Error
              nil
            end
            if test.result == "valid"
              (signature || fail "a valid case that did not sign").hexstring.should eq(test.signature)
            else
              signature.should be_nil
            end
          end
          VectorCaseCount.record_in_group({{ parameter_set }}, "Wycheproof", file_name)
        end
      end
    end
  end
{% end %}
