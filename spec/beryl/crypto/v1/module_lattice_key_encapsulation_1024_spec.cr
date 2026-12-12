require "../../../spec_helper"

private alias MLKEM1024 = Beryl::Crypto::V1::MLKEM1024

private ROUND_TRIP_KEY_COUNT = 1_000

describe Beryl::Crypto::V1::ModuleLatticeKeyEncapsulation1024 do
  it "has the sizes of FIPS 203 for ML-KEM-1024" do
    MLKEM1024::ENCAPSULATION_KEY_SIZE.should eq(1568)
    MLKEM1024::DECAPSULATION_KEY_SIZE.should eq(3168)
    MLKEM1024::CIPHERTEXT_SIZE.should eq(1568)
    key = MLKEM1024::DecapsulationKey.generate
    key.to_slice.size.should eq(MLKEM1024::DECAPSULATION_KEY_SIZE)
    key.encapsulation_key.to_slice.size.should eq(MLKEM1024::ENCAPSULATION_KEY_SIZE)
    encapsulation = key.encapsulation_key.encapsulate
    encapsulation.ciphertext.size.should eq(MLKEM1024::CIPHERTEXT_SIZE)
    encapsulation.shared_secret.size.should eq(MLKEM1024::SHARED_SECRET_SIZE)
  end

  it "agrees on the shared secret for #{ROUND_TRIP_KEY_COUNT} random key pairs" do
    ROUND_TRIP_KEY_COUNT.times do
      key = MLKEM1024::DecapsulationKey.generate
      encapsulation_key = MLKEM1024::EncapsulationKey.new(key.encapsulation_key.to_slice)
      encapsulation = encapsulation_key.encapsulate
      key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
    end
  end

  it "reads its own 3,168-byte form back to a key that decapsulates the same" do
    key = MLKEM1024::DecapsulationKey.generate
    copy = MLKEM1024::DecapsulationKey.new(key.to_slice)
    copy.to_slice.should eq(key.to_slice)
    copy.encapsulation_key.should eq(key.encapsulation_key)
    encapsulation = key.encapsulation_key.encapsulate
    copy.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
  end

  it "keeps the seed d ‖ z of a generated key, and none for a key read from 3,168 bytes" do
    key = MLKEM1024::DecapsulationKey.generate
    seed = key.seed
    raise "a generated key has no seed" unless seed
    seed.size.should eq(64)
    MLKEM1024::DecapsulationKey.from_seed(seed[0, 32], seed[32, 32]).to_slice.should eq(key.to_slice)
    d = Random::Secure.random_bytes(32)
    z = Random::Secure.random_bytes(32)
    MLKEM1024::DecapsulationKey.from_seed(d, z).seed.should eq(d + z)
    MLKEM1024::DecapsulationKey.new(key.to_slice).seed.should be_nil
  end

  it "gives no seed after the key is wiped" do
    key = MLKEM1024::DecapsulationKey.generate
    key.wipe
    key.seed.should be_nil
  end

  it "wipes the shared secret of an encapsulation in place" do
    encapsulation = MLKEM1024::DecapsulationKey.generate.encapsulation_key.encapsulate
    view = encapsulation.shared_secret
    encapsulation.wipe
    view.should eq(Bytes.new(32))
    encapsulation.shared_secret.should eq(Bytes.new(32))
  end

  it "derives the same key from the same seeds" do
    d = Random::Secure.random_bytes(32)
    z = Random::Secure.random_bytes(32)
    MLKEM1024::DecapsulationKey.from_seed(d, z).to_slice.should eq(MLKEM1024::DecapsulationKey.from_seed(d, z).to_slice)
  end

  describe "implicit rejection" do
    it "returns J(z ‖ c) for a ciphertext with one bit flipped" do
      d = Random::Secure.random_bytes(32)
      z = Random::Secure.random_bytes(32)
      key = MLKEM1024::DecapsulationKey.from_seed(d, z)
      encapsulation = key.encapsulation_key.encapsulate

      {0, 1, 700, 1407, 1408, 1567}.each do |byte_index|
        altered = encapsulation.ciphertext.dup
        altered[byte_index] ^= 1_u8 << (byte_index % 8)
        rejection_secret = Beryl::Crypto::V1::SHAKE256.new.update(z).update(altered).squeeze(32)

        shared_secret = key.decapsulate(altered)
        shared_secret.should eq(rejection_secret)
        shared_secret.should_not eq(encapsulation.shared_secret)
      end
    end

    it "gives different secrets for different altered ciphertexts" do
      key = MLKEM1024::DecapsulationKey.generate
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
      key = MLKEM1024::DecapsulationKey.generate
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch) { key.decapsulate(Bytes.new(1567)) }
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch) { key.decapsulate(Bytes.new(1569)) }
      key.decapsulate(Bytes.new(MLKEM1024::CIPHERTEXT_SIZE)).size.should eq(32)
    end

    it "refuses an encapsulation key of the wrong size or with a coefficient not below q" do
      encoded = MLKEM1024::DecapsulationKey.generate.encapsulation_key.to_slice
      MLKEM1024::EncapsulationKey.new(encoded).to_slice.should eq(encoded)
      expect_raises(Beryl::Crypto::InvalidEncapsulationKey, /\Aan ML-KEM-1024 encapsulation key is 1568 bytes, not 1567\z/) do
        MLKEM1024::EncapsulationKey.new(encoded[0, 1567])
      end
      expect_raises(Beryl::Crypto::InvalidEncapsulationKey, /\Aan ML-KEM-1024 encapsulation key is 1568 bytes, not 1569\z/) do
        MLKEM1024::EncapsulationKey.new(encoded + Bytes[0])
      end

      # First 12-bit coefficient (even position): 0 and q - 1 (3328) accepted; q (3329) and 4095 refused.
      {0, 3328}.each do |coefficient|
        candidate = encoded.dup
        candidate[0] = (coefficient & 0xff).to_u8
        candidate[1] = (candidate[1] & 0xf0_u8) | ((coefficient >> 8) & 0x0f).to_u8
        MLKEM1024::EncapsulationKey.new(candidate).to_slice.should eq(candidate)
      end
      {3329, 4095}.each do |coefficient|
        candidate = encoded.dup
        candidate[0] = (coefficient & 0xff).to_u8
        candidate[1] = (candidate[1] & 0xf0_u8) | ((coefficient >> 8) & 0x0f).to_u8
        expect_raises(
          Beryl::Crypto::InvalidEncapsulationKey,
          /\Aan ML-KEM-1024 encapsulation key holds a coefficient not below q \(FIPS 203 §7\.2\)\z/
        ) do
          MLKEM1024::EncapsulationKey.new(candidate)
        end
      end

      # Second 12-bit coefficient (odd position): 0 and q - 1 (3328) accepted; q (3329) and 4095 refused.
      {0, 3328}.each do |coefficient|
        candidate = encoded.dup
        candidate[1] = (candidate[1] & 0x0f_u8) | ((coefficient & 0x0f) << 4).to_u8
        candidate[2] = ((coefficient >> 4) & 0xff).to_u8
        MLKEM1024::EncapsulationKey.new(candidate).to_slice.should eq(candidate)
      end
      {3329, 4095}.each do |coefficient|
        candidate = encoded.dup
        candidate[1] = (candidate[1] & 0x0f_u8) | ((coefficient & 0x0f) << 4).to_u8
        candidate[2] = ((coefficient >> 4) & 0xff).to_u8
        expect_raises(
          Beryl::Crypto::InvalidEncapsulationKey,
          /\Aan ML-KEM-1024 encapsulation key holds a coefficient not below q \(FIPS 203 §7\.2\)\z/
        ) do
          MLKEM1024::EncapsulationKey.new(candidate)
        end
      end
    end

    it "refuses a decapsulation key of the wrong size or whose hash does not match" do
      expanded = MLKEM1024::DecapsulationKey.generate.to_slice
      MLKEM1024::DecapsulationKey.new(expanded).to_slice.should eq(expanded)
      expect_raises(Beryl::Crypto::InvalidDecapsulationKey, /\Aan ML-KEM-1024 decapsulation key is 3168 bytes, not 3167\z/) do
        MLKEM1024::DecapsulationKey.new(expanded[0, 3167])
      end
      expect_raises(Beryl::Crypto::InvalidDecapsulationKey, /\Aan ML-KEM-1024 decapsulation key is 3168 bytes, not 3169\z/) do
        MLKEM1024::DecapsulationKey.new(expanded + Bytes[0])
      end
      expanded[3104] ^= 1_u8
      expect_raises(
        Beryl::Crypto::InvalidDecapsulationKey,
        /\Athe hash inside this ML-KEM-1024 decapsulation key does not match its encapsulation key \(FIPS 203 §7\.3\)\z/
      ) do
        MLKEM1024::DecapsulationKey.new(expanded)
      end
    end

    it "refuses seeds and messages that are not 32 bytes" do
      key = MLKEM1024::DecapsulationKey.from_seed(Bytes.new(32, 1_u8), Bytes.new(32, 2_u8))
      encapsulation_key = key.encapsulation_key
      encapsulation_key.encapsulate(Bytes.new(32, 3_u8)).ciphertext.size.should eq(MLKEM1024::CIPHERTEXT_SIZE)

      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 31 and 32\z/) do
        MLKEM1024::DecapsulationKey.from_seed(Bytes.new(31), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 33 and 32\z/) do
        MLKEM1024::DecapsulationKey.from_seed(Bytes.new(33), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 32 and 31\z/) do
        MLKEM1024::DecapsulationKey.from_seed(Bytes.new(32), Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\AML-KEM seeds d and z are 32 bytes each, not 32 and 33\z/) do
        MLKEM1024::DecapsulationKey.from_seed(Bytes.new(32), Bytes.new(33))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-KEM message is 32 bytes, not 31\z/) do
        encapsulation_key.encapsulate(Bytes.new(31))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aan ML-KEM message is 32 bytes, not 33\z/) do
        encapsulation_key.encapsulate(Bytes.new(33))
      end
    end

    it "refuses wrong sizes in the K-PKE internals with a Beryl::Crypto::Error" do
      key = MLKEM1024::DecapsulationKey.generate
      encapsulation_key = key.encapsulation_key
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1568), Bytes.new(32), Bytes.new(31)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1567), Bytes.new(32), Bytes.new(32)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) { encapsulation_key.encrypt(Bytes.new(1568), Bytes.new(33), Bytes.new(32)) }
      expect_raises(Beryl::Crypto::KeySizeMismatch) do
        MLKEM1024::DecapsulationKey.generate_from_expanded_seeds(Bytes.new(31), Bytes.new(32), Bytes.new(32))
      end
      expect_raises(Beryl::Crypto::KeySizeMismatch) do
        MLKEM1024::DecapsulationKey.generate_from_expanded_seeds(Bytes.new(32), Bytes.new(32), Bytes.new(0))
      end
    end

    it "raises only errors that descend from Beryl::Crypto::Error" do
      expect_raises(Beryl::Crypto::Error) { MLKEM1024::EncapsulationKey.new(Bytes.new(5)) }
      expect_raises(Beryl::Crypto::Error) { MLKEM1024::DecapsulationKey.new(Bytes.new(5)) }
    end
  end
end
