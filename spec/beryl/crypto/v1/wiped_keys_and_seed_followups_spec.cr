require "../../../spec_helper"

private class WriteFailingIO < IO
  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("simulated ClientHello write failure")
  end
end

describe "Post-quantum follow-ups: wiped keys, seed block form, and failed ClientHello wipe (#60)" do
  it "raises KeyWiped when a wiped X25519::PrivateKey is used" do
    key = Beryl::Crypto::V1::X25519::PrivateKey.generate
    peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key
    key.is_wiped?.should be_false
    key.shared_secret(peer).should_not be_nil

    key.wipe
    key.is_wiped?.should be_true
    key.to_slice.all?(&.zero?).should be_true

    expect_raises(Beryl::Crypto::KeyWiped, "this X25519 private key was wiped") do
      key.public_key
    end
    expect_raises(Beryl::Crypto::KeyWiped, "this X25519 private key was wiped") do
      key.shared_secret(peer)
    end
  end

  it "raises KeyWiped when a wiped P256::PrivateKey is used" do
    key = Beryl::Crypto::V1::P256::PrivateKey.generate
    peer = Beryl::Crypto::V1::P256::PrivateKey.generate.public_key
    key.is_wiped?.should be_false
    key.sign("before wipe").should_not be_empty
    key.shared_secret(peer).size.should eq(32)

    key.wipe
    key.is_wiped?.should be_true
    key.to_slice.all?(&.zero?).should be_true

    expect_raises(Beryl::Crypto::KeyWiped, "this P-256 private key was wiped") do
      key.sign("after wipe")
    end
    expect_raises(Beryl::Crypto::KeyWiped, "this P-256 private key was wiped") do
      key.sign_digest(Beryl::Crypto::V1::SHA256.digest("after wipe"), Beryl::Crypto::V1::SHA256)
    end
    expect_raises(Beryl::Crypto::KeyWiped, "this P-256 private key was wiped") do
      key.shared_secret(peer)
    end
  end

  it "raises KeyWiped when a wiped P384::PrivateKey is used" do
    key = Beryl::Crypto::V1::P384::PrivateKey.generate
    peer = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key
    key.is_wiped?.should be_false
    key.sign("before wipe").should_not be_empty
    key.shared_secret(peer).size.should eq(48)

    key.wipe
    key.is_wiped?.should be_true
    key.to_slice.all?(&.zero?).should be_true

    expect_raises(Beryl::Crypto::KeyWiped, "this P-384 private key was wiped") do
      key.sign("after wipe")
    end
    expect_raises(Beryl::Crypto::KeyWiped, "this P-384 private key was wiped") do
      key.sign_digest(Beryl::Crypto::V1::SHA384.digest("after wipe"), Beryl::Crypto::V1::SHA384)
    end
    expect_raises(Beryl::Crypto::KeyWiped, "this P-384 private key was wiped") do
      key.shared_secret(peer)
    end
  end

  {% for entry in [{Beryl::Crypto::V1::MLKEM768, "ML-KEM-768"}, {Beryl::Crypto::V1::MLKEM1024, "ML-KEM-1024"}] %}
    it "raises KeyWiped when a wiped #{{{ entry[1] }}} DecapsulationKey is used" do
      key = {{ entry[0] }}::DecapsulationKey.generate
      encapsulation = key.encapsulation_key.encapsulate
      key.is_wiped?.should be_false
      key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)

      key.wipe
      key.is_wiped?.should be_true
      key.seed.should be_nil

      expect_raises(Beryl::Crypto::KeyWiped, "this #{{{ entry[1] }}} decapsulation key was wiped") do
        key.decapsulate(encapsulation.ciphertext)
      end
    end
  {% end %}

  it "raises KeyWiped when any wiped Beryl::TLS::KeyExchange is used" do
    x25519_exchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
    x25519_peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
    x25519_exchange.wipe
    x25519_exchange.is_wiped?.should be_true
    expect_raises(Beryl::Crypto::KeyWiped, "this X25519 key exchange was wiped") { x25519_exchange.public_key_bytes }
    expect_raises(Beryl::Crypto::KeyWiped, "this X25519 key exchange was wiped") { x25519_exchange.shared_secret(x25519_peer) }

    p256_exchange = Beryl::TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
    p256_peer = Beryl::Crypto::V1::P256::PrivateKey.generate.public_key.to_uncompressed
    p256_exchange.wipe
    p256_exchange.is_wiped?.should be_true
    expect_raises(Beryl::Crypto::KeyWiped, "this Secp256r1 key exchange was wiped") { p256_exchange.public_key_bytes }
    expect_raises(Beryl::Crypto::KeyWiped, "this Secp256r1 key exchange was wiped") { p256_exchange.shared_secret(p256_peer) }

    p384_exchange = Beryl::TLS::Secp384r1Exchange.new(Beryl::Crypto::V1::P384::PrivateKey.generate)
    p384_peer = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
    p384_exchange.wipe
    p384_exchange.is_wiped?.should be_true
    expect_raises(Beryl::Crypto::KeyWiped, "this Secp384r1 key exchange was wiped") { p384_exchange.public_key_bytes }
    expect_raises(Beryl::Crypto::KeyWiped, "this Secp384r1 key exchange was wiped") { p384_exchange.shared_secret(p384_peer) }

    hybrid_exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
      Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
      Beryl::Crypto::V1::X25519::PrivateKey.generate,
    )
    hybrid_server_share = Bytes.new(Beryl::TLS::X25519MLKEM768Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
    hybrid_exchange.wipe
    hybrid_exchange.is_wiped?.should be_true
    expect_raises(Beryl::Crypto::KeyWiped, "this X25519MLKEM768 key exchange was wiped") { hybrid_exchange.public_key_bytes }
    expect_raises(Beryl::Crypto::KeyWiped, "this X25519MLKEM768 key exchange was wiped") { hybrid_exchange.shared_secret(hybrid_server_share) }

    mlkem_exchange = Beryl::TLS::MLKEM1024Exchange.new(Beryl::Crypto::V1::MLKEM1024::DecapsulationKey.generate)
    mlkem_server_share = Bytes.new(Beryl::TLS::MLKEM1024Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
    mlkem_exchange.wipe
    mlkem_exchange.is_wiped?.should be_true
    expect_raises(Beryl::Crypto::KeyWiped, "this MLKEM1024 key exchange was wiped") { mlkem_exchange.public_key_bytes }
    expect_raises(Beryl::Crypto::KeyWiped, "this MLKEM1024 key exchange was wiped") { mlkem_exchange.shared_secret(mlkem_server_share) }
  end

  {% for kem in [Beryl::Crypto::V1::MLKEM768, Beryl::Crypto::V1::MLKEM1024] %}
    it "wipes the yielded seed copy in #{{{ kem }}::PARAMETER_SET_NAME} DecapsulationKey#seed(&) even when the block raises" do
      d = Bytes.new(32) { |index| (index + 1).to_u8 }
      z = Bytes.new(32) { |index| (index + 0x41).to_u8 }
      key = {{ kem }}::DecapsulationKey.from_seed(d, z)

      yielded_copy = Bytes.empty
      result = key.seed do |seed_bytes|
        yielded_copy = seed_bytes
        seed_bytes.should eq(d + z)
        :captured
      end
      result.should eq(:captured)
      yielded_copy.size.should eq(64)
      yielded_copy.all?(&.zero?).should be_true

      # Also wipes when the block raises.
      raised_copy = Bytes.empty
      expect_raises(ArgumentError, "boom") do
        key.seed do |seed_bytes|
          raised_copy = seed_bytes
          raise ArgumentError.new("boom")
        end
      end
      raised_copy.size.should eq(64)
      raised_copy.all?(&.zero?).should be_true

      # Returns nil without yielding for an expanded-only key or a wiped key.
      expanded_only = {{ kem }}::DecapsulationKey.new(key.to_slice)
      was_called = false
      expanded_only.seed { was_called = true }.should be_nil
      was_called.should be_false

      key.wipe
      key.seed { was_called = true }.should be_nil
      was_called.should be_false
    end
  {% end %}

  it "wipes the first ClientHello key shares immediately when writing the ClientHello fails" do
    randomness = TlsHarness::FixedRandomness.new
    mlkem_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
    hybrid_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
    standalone_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
    randomness.list_of_mlkem768_keys << mlkem_key
    randomness.list_of_x25519_keys << hybrid_x25519_key
    randomness.list_of_x25519_keys << standalone_x25519_key

    client_context = TlsHarness.client_context
    client_context.randomness = randomness

    expect_raises(IO::Error, "simulated ClientHello write failure") do
      Beryl::TLS::Socket::Client.new(WriteFailingIO.new, client_context, hostname: "localhost")
    end

    mlkem_key.is_wiped?.should be_true
    mlkem_key.to_slice[0, 1152].all?(&.zero?).should be_true
    hybrid_x25519_key.is_wiped?.should be_true
    hybrid_x25519_key.to_slice.all?(&.zero?).should be_true
    standalone_x25519_key.is_wiped?.should be_true
    standalone_x25519_key.to_slice.all?(&.zero?).should be_true
  end

  {% for entry in [{Beryl::Crypto::V1::MLKEM768, "ML-KEM-768"}, {Beryl::Crypto::V1::MLKEM1024, "ML-KEM-1024"}] %}
    it "recovers the same m′ for a valid #{{{ entry[1] }}} ciphertext and a 1-LSB-flipped invalid ciphertext while rejecting implicitly" do
      d = Bytes.new(32) { |index| (index + 3).to_u8 }
      z = Bytes.new(32) { |index| (index + 0x51).to_u8 }
      message = Bytes.new(32) { |index| (index + 0x21).to_u8 }
      key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)
      encapsulation = key.encapsulation_key.encapsulate(message)
      altered = encapsulation.ciphertext.dup
      altered[0] ^= 1_u8

      key.decrypt_message_for_check(encapsulation.ciphertext).should eq(message)
      key.decrypt_message_for_check(altered).should eq(message)
      key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
      key.decapsulate(altered).should_not eq(encapsulation.shared_secret)

      expected_size = {{ entry[0] }}::CIPHERTEXT_SIZE
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch, "an #{{{ entry[1] }}} ciphertext is #{expected_size} bytes, not 0") do
        key.decrypt_message_for_check(Bytes.empty)
      end
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch, "an #{{{ entry[1] }}} ciphertext is #{expected_size} bytes, not #{expected_size - 1}") do
        key.decrypt_message_for_check(Bytes.new(expected_size - 1))
      end
      expect_raises(Beryl::Crypto::CiphertextSizeMismatch, "an #{{{ entry[1] }}} ciphertext is #{expected_size} bytes, not #{expected_size + 1}") do
        key.decrypt_message_for_check(Bytes.new(expected_size + 1))
      end

      key.wipe
      expect_raises(Beryl::Crypto::KeyWiped, "this #{{{ entry[1] }}} decapsulation key was wiped") do
        key.decrypt_message_for_check(encapsulation.ciphertext)
      end
    end
  {% end %}
end
