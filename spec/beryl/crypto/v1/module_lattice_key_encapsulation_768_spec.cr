require "../../../spec_helper"

private alias MLKEM768 = Beryl::Crypto::V1::MLKEM768

private ROUND_TRIP_KEY_COUNT = 1_000

describe Beryl::Crypto::V1::ModuleLatticeKeyEncapsulation768 do
  it "has the sizes of FIPS 203 for ML-KEM-768" do
    MLKEM768::ENCAPSULATION_KEY_SIZE.should eq(1184)
    MLKEM768::DECAPSULATION_KEY_SIZE.should eq(2400)
    MLKEM768::CIPHERTEXT_SIZE.should eq(1088)
    key = MLKEM768::DecapsulationKey.generate
    key.to_slice.size.should eq(MLKEM768::DECAPSULATION_KEY_SIZE)
    key.encapsulation_key.to_slice.size.should eq(MLKEM768::ENCAPSULATION_KEY_SIZE)
    encapsulation = key.encapsulation_key.encapsulate
    encapsulation.ciphertext.size.should eq(MLKEM768::CIPHERTEXT_SIZE)
    encapsulation.shared_secret.size.should eq(MLKEM768::SHARED_SECRET_SIZE)
  end

  it "agrees on the shared secret for #{ROUND_TRIP_KEY_COUNT} random key pairs" do
    ROUND_TRIP_KEY_COUNT.times do
      key = MLKEM768::DecapsulationKey.generate
      encapsulation_key = MLKEM768::EncapsulationKey.new(key.encapsulation_key.to_slice)
      encapsulation = encapsulation_key.encapsulate
      key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
    end
  end

  it "reads its own 2,400-byte form back to a key that decapsulates the same" do
    key = MLKEM768::DecapsulationKey.generate
    copy = MLKEM768::DecapsulationKey.new(key.to_slice)
    copy.to_slice.should eq(key.to_slice)
    copy.encapsulation_key.should eq(key.encapsulation_key)
    encapsulation = key.encapsulation_key.encapsulate
    copy.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
  end

  it "keeps the seed d ‖ z of a generated key, and none for a key read from 2,400 bytes" do
    key = MLKEM768::DecapsulationKey.generate
    seed = key.seed
    raise "a generated key has no seed" unless seed
    seed.size.should eq(64)
    MLKEM768::DecapsulationKey.from_seed(seed[0, 32], seed[32, 32]).to_slice.should eq(key.to_slice)
    d = Random::Secure.random_bytes(32)
    z = Random::Secure.random_bytes(32)
    MLKEM768::DecapsulationKey.from_seed(d, z).seed.should eq(d + z)
    MLKEM768::DecapsulationKey.new(key.to_slice).seed.should be_nil
  end

  it "gives no seed after the key is wiped" do
    key = MLKEM768::DecapsulationKey.generate
    key.wipe
    key.seed.should be_nil
  end

  it "wipes the shared secret of an encapsulation in place" do
    encapsulation = MLKEM768::DecapsulationKey.generate.encapsulation_key.encapsulate
    view = encapsulation.shared_secret
    encapsulation.wipe
    view.should eq(Bytes.new(32))
    encapsulation.shared_secret.should eq(Bytes.new(32))
  end

  it "derives the same key from the same seeds" do
    d = Random::Secure.random_bytes(32)
    z = Random::Secure.random_bytes(32)
    MLKEM768::DecapsulationKey.from_seed(d, z).to_slice.should eq(MLKEM768::DecapsulationKey.from_seed(d, z).to_slice)
  end

  describe "implicit rejection" do
    it "returns J(z ‖ c) for a ciphertext with one bit flipped" do
      d = Random::Secure.random_bytes(32)
      z = Random::Secure.random_bytes(32)
      key = MLKEM768::DecapsulationKey.from_seed(d, z)
      encapsulation = key.encapsulation_key.encapsulate

      {0, 1, 500, 959, 960, 1087}.each do |byte_index|
        altered = encapsulation.ciphertext.dup
        altered[byte_index] ^= 1_u8 << (byte_index % 8)
        rejection_secret = Beryl::Crypto::V1::SHAKE256.new.update(z).update(altered).squeeze(32)

        shared_secret = key.decapsulate(altered)
        shared_secret.should eq(rejection_secret)
        shared_secret.should_not eq(encapsulation.shared_secret)
      end
    end

    it "gives different secrets for different altered ciphertexts" do
      key = MLKEM768::DecapsulationKey.generate
      ciphertext = key.encapsulation_key.encapsulate.ciphertext
      first = ciphertext.dup
      first[10] ^= 1_u8
      second = ciphertext.dup
      second[11] ^= 1_u8
      key.decapsulate(first).should_not eq(key.decapsulate(second))
    end
  end

  describe "refusals" do
    it "refuses a ciphertext of the wrong size and nothing else" do
      key = MLKEM768::DecapsulationKey.generate
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch) { key.decapsulate(Bytes.new(1087)) }
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch) { key.decapsulate(Bytes.new(1089)) }
      key.decapsulate(Bytes.new(MLKEM768::CIPHERTEXT_SIZE)).size.should eq(32)
    end

    it "refuses an encapsulation key of the wrong size or with a coefficient not below q" do
      encoded = MLKEM768::DecapsulationKey.generate.encapsulation_key.to_slice
      MLKEM768::EncapsulationKey.new(encoded).to_slice.should eq(encoded)
      expect_raises(Beryl::Crypto::InvalidEncapsulationKey, /\Aan ML-KEM-768 encapsulation key is 1184 bytes, not 1183\z/) do
        MLKEM768::EncapsulationKey.new(encoded[0, 1183])
      end
      expect_raises(Beryl::Crypto::InvalidEncapsulationKey, /\Aan ML-KEM-768 encapsulation key is 1184 bytes, not 1185\z/) do
        MLKEM768::EncapsulationKey.new(encoded + Bytes[0])
      end

      # First 12-bit coefficient (even position): 0 and q - 1 (3328) accepted; q (3329) and 4095 refused.
      {0, 3328}.each do |coefficient|
        candidate = encoded.dup
        candidate[0] = (coefficient & 0xff).to_u8
        candidate[1] = (candidate[1] & 0xf0_u8) | ((coefficient >> 8) & 0x0f).to_u8
        MLKEM768::EncapsulationKey.new(candidate).to_slice.should eq(candidate)
      end
      {3329, 4095}.each do |coefficient|
        candidate = encoded.dup
        candidate[0] = (coefficient & 0xff).to_u8
        candidate[1] = (candidate[1] & 0xf0_u8) | ((coefficient >> 8) & 0x0f).to_u8
        expect_raises(
          Beryl::Crypto::InvalidEncapsulationKey,
          /\Aan ML-KEM-768 encapsulation key holds a coefficient not below q \(FIPS 203 §7\.2\)\z/
        ) do
          MLKEM768::EncapsulationKey.new(candidate)
        end
      end

      # Second 12-bit coefficient (odd position): 0 and q - 1 (3328) accepted; q (3329) and 4095 refused.
      {0, 3328}.each do |coefficient|
        candidate = encoded.dup
        candidate[1] = (candidate[1] & 0x0f_u8) | ((coefficient & 0x0f) << 4).to_u8
        candidate[2] = ((coefficient >> 4) & 0xff).to_u8
        MLKEM768::EncapsulationKey.new(candidate).to_slice.should eq(candidate)
      end
      {3329, 4095}.each do |coefficient|
        candidate = encoded.dup
        candidate[1] = (candidate[1] & 0x0f_u8) | ((coefficient & 0x0f) << 4).to_u8
        candidate[2] = ((coefficient >> 4) & 0xff).to_u8
        expect_raises(
          Beryl::Crypto::InvalidEncapsulationKey,
          /\Aan ML-KEM-768 encapsulation key holds a coefficient not below q \(FIPS 203 §7\.2\)\z/
        ) do
          MLKEM768::EncapsulationKey.new(candidate)
        end
      end
    end

    it "refuses a decapsulation key of the wrong size or whose hash does not match" do
      expanded = MLKEM768::DecapsulationKey.generate.to_slice
      MLKEM768::DecapsulationKey.new(expanded).to_slice.should eq(expanded)
      expect_raises(Beryl::Crypto::InvalidDecapsulationKey, /\Aan ML-KEM-768 decapsulation key is 2400 bytes, not 2399\z/) do
        MLKEM768::DecapsulationKey.new(expanded[0, 2399])
      end
      expect_raises(Beryl::Crypto::InvalidDecapsulationKey, /\Aan ML-KEM-768 decapsulation key is 2400 bytes, not 2401\z/) do
        MLKEM768::DecapsulationKey.new(expanded + Bytes[0])
      end
      expanded[2336] ^= 1_u8
      expect_raises(
        Beryl::Crypto::InvalidDecapsulationKey,
        /\Athe hash inside this ML-KEM-768 decapsulation key does not match its encapsulation key \(FIPS 203 §7\.3\)\z/
      ) do
        MLKEM768::DecapsulationKey.new(expanded)
      end
    end

    it "refuses seeds and messages that are not 32 bytes" do
      key = MLKEM768::DecapsulationKey.from_seed(Bytes.new(32, 1_u8), Bytes.new(32, 2_u8))
      encapsulation_key = key.encapsulation_key
      encapsulation_key.encapsulate(Bytes.new(32, 3_u8)).ciphertext.size.should eq(MLKEM768::CIPHERTEXT_SIZE)

      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 31 and 32\z/) do
        MLKEM768::DecapsulationKey.from_seed(Bytes.new(31), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 33 and 32\z/) do
        MLKEM768::DecapsulationKey.from_seed(Bytes.new(33), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 32 and 31\z/) do
        MLKEM768::DecapsulationKey.from_seed(Bytes.new(32), Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 32 and 33\z/) do
        MLKEM768::DecapsulationKey.from_seed(Bytes.new(32), Bytes.new(33))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-KEM message is 32 bytes, not 31\z/) do
        encapsulation_key.encapsulate(Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-KEM message is 32 bytes, not 33\z/) do
        encapsulation_key.encapsulate(Bytes.new(33))
      end
    end

    it "refuses wrong sizes in the K-PKE internals with a Beryl::Crypto::Error" do
      key = MLKEM768::DecapsulationKey.generate
      encapsulation_key = key.encapsulation_key
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1088), Bytes.new(32), Bytes.new(31)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1087), Bytes.new(32), Bytes.new(32)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1088), Bytes.new(33), Bytes.new(32)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) do
        MLKEM768::DecapsulationKey.generate_from_expanded_seeds(Bytes.new(31), Bytes.new(32), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch) do
        MLKEM768::DecapsulationKey.generate_from_expanded_seeds(Bytes.new(32), Bytes.new(32), Bytes.new(0))
      end
    end

    it "raises only errors that descend from Beryl::Crypto::Error" do
      expect_raises(Beryl::Crypto::Error) { MLKEM768::EncapsulationKey.new(Bytes.new(5)) }
      expect_raises(Beryl::Crypto::Error) { MLKEM768::DecapsulationKey.new(Bytes.new(5)) }
    end
  end
end

describe "SHA-3 and SHAKE streaming" do
  it "gives the same digest for any split of the message" do
    message = Random::Secure.random_bytes(1_000)
    expected_256 = Beryl::Crypto::V1::SHA3_256.digest(message)
    expected_512 = Beryl::Crypto::V1::SHA3_512.digest(message)
    {0, 1, 71, 72, 135, 136, 137, 999}.each do |split|
      Beryl::Crypto::V1::SHA3_256.new.update(message[0, split]).update(message[split, message.size - split]).final.should eq(expected_256)
      Beryl::Crypto::V1::SHA3_512.new.update(message[0, split]).update(message[split, message.size - split]).final.should eq(expected_512)
    end
  end

  it "continues one output stream across squeezes" do
    expected = Beryl::Crypto::V1::SHAKE128.digest("seed", 1_000)
    reader = Beryl::Crypto::V1::SHAKE128.new.update("se").update("ed")
    (reader.squeeze(1) + reader.squeeze(167) + reader.squeeze(169) + reader.squeeze(663)).should eq(expected)
  end

  it "refuses input after output, until reset" do
    reader = Beryl::Crypto::V1::SHAKE256.new.update("abc")
    reader.squeeze(10)
    reader.squeezing?.should be_true
    expect_raises(Beryl::Crypto::AbsorbAfterSqueeze) { reader.update("more") }
    reader.reset.update("abc").squeeze(32).should eq(Beryl::Crypto::V1::SHAKE256.digest("abc", 32))
  end

  it "writes a SHA-3 digest only into a buffer of exactly the digest size (FIPS 202 section 6.1)" do
    {
      {Beryl::Crypto::V1::SHA3_224, 28},
      {Beryl::Crypto::V1::SHA3_256, 32},
      {Beryl::Crypto::V1::SHA3_384, 48},
      {Beryl::Crypto::V1::SHA3_512, 64},
    }.each do |hash_class, digest_bytesize|
      expected = hash_class.digest("abc")
      expected.size.should eq(digest_bytesize)

      # Exact digest size (smallest and largest valid).
      exact_buffer = Bytes.new(digest_bytesize)
      hash_class.new.update("abc").final(exact_buffer)
      exact_buffer.should eq(expected)

      # One step below and one step above.
      expect_raises(Beryl::Crypto::OutputSizeMismatch, /\Athe digest is #{digest_bytesize} bytes, the buffer holds #{digest_bytesize - 1}\z/) do
        hash_class.new.update("abc").final(Bytes.new(digest_bytesize - 1))
      end
      expect_raises(Beryl::Crypto::OutputSizeMismatch, /\Athe digest is #{digest_bytesize} bytes, the buffer holds #{digest_bytesize + 1}\z/) do
        hash_class.new.update("abc").final(Bytes.new(digest_bytesize + 1))
      end
    end
  end

  it "accepts a 0-byte SHAKE output and refuses a negative output size (FIPS 202 section 6.2)" do
    {Beryl::Crypto::V1::SHAKE128, Beryl::Crypto::V1::SHAKE256}.each do |xof_class|
      expected = xof_class.digest("abc", 32)

      # Smallest valid: 0 bytes leaves the output stream at byte 0.
      xof_class.digest("abc", 0).should eq(Bytes.empty)

      reader = xof_class.new.update("abc")
      reader.squeeze(0).should eq(Bytes.empty)
      reader.squeezing?.should be_true
      reader.squeeze(32).should eq(expected)

      slice_reader = xof_class.new.update("abc")
      slice_reader.squeeze(Bytes.empty)
      slice_reader.squeezing?.should be_true
      slice_reader.squeeze(32).should eq(expected)

      # One step below: -1 raises OutputSizeMismatch with the exact message.
      expect_raises(Beryl::Crypto::OutputSizeMismatch, /\Acannot read -1 bytes of output\z/) do
        xof_class.new.squeeze(-1)
      end
      expect_raises(Beryl::Crypto::OutputSizeMismatch, /\Acannot read -1 bytes of output\z/) do
        xof_class.digest("abc", -1)
      end
    end
  end

  it "resets a SHA-3 digest to start again" do
    hash = Beryl::Crypto::V1::SHA3_256.new
    hash.update("abc").final
    hash.reset.update("abc").hexfinal.should eq("3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532")
  end
end
