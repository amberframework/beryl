require "../../../spec_helper"
require "../../../support/mlkem_timing_check_helper"

private class WriteFailingIO < IO
  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
    raise IO::Error.new("simulated ClientHello write failure")
  end
end

private class WriteObservingIO < IO
  getter? saw_write = false
  getter? observed_all_zero_during_write = false

  def initialize(@watched_bytes : Bytes)
  end

  def read(slice : Bytes) : Int32
    0
  end

  def write(slice : Bytes) : Nil
    unless @saw_write
      @saw_write = true
      @observed_all_zero_during_write = @watched_bytes.all?(&.zero?)
    end
  end
end

private def expect_key_wiped(expected_message : String, &) : Nil
  error = expect_raises(Beryl::Crypto::KeyWiped) { yield }
  error.message.should eq(expected_message)
end

private def assert_exchange_dup_shares_wipe_state(
  peer_share : Bytes,
  expected_message : String,
  &build : -> Beryl::TLS::KeyExchange
) : Nil
  original = build.call
  duplicate = original.dup
  original.wiped?.should be_false
  duplicate.wiped?.should be_false

  original.wipe
  original.wiped?.should be_true
  duplicate.wiped?.should be_true
  expect_key_wiped(expected_message) { duplicate.public_key_bytes }
  expect_key_wiped(expected_message) { duplicate.shared_secret(peer_share) }

  second_original = build.call
  second_duplicate = second_original.dup
  second_duplicate.wipe
  second_duplicate.wiped?.should be_true
  second_original.wiped?.should be_true
  expect_key_wiped(expected_message) { second_original.public_key_bytes }
  expect_key_wiped(expected_message) { second_original.shared_secret(peer_share) }
end

private def make_test_session_ticket(
  *,
  suite : Beryl::TLS::CipherSuite,
  verifier : Beryl::TLS::CertificateVerifier,
  is_cnsa_2 : Bool = false,
) : {Beryl::TLS::SessionTicket, Bytes}
  psk = Bytes.new(suite.hash_algorithm.bytesize) { |index| (index + 0x21).to_u8 }
  ticket = Beryl::TLS::SessionTicket.new(
    server_name: "localhost",
    cipher_suite: suite,
    resumption_pre_shared_key: psk,
    ticket: Bytes[1_u8, 2_u8, 3_u8, 4_u8],
    ticket_age_add: 0x01020304_u32,
    received_at: Time.instant,
    lifetime: 1.hour,
    alpn_protocol: nil,
    certificate_verifier: verifier,
    is_established_under_cnsa_2_profile: is_cnsa_2,
  )
  {ticket, psk}
end

describe Beryl::Crypto::V1::DiffieHellmanOverCurve25519::PrivateKey do
  describe "#public_key" do
    it "returns the 32-byte public key before wiping" do
      key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      key.public_key.to_slice.size.should eq(32)
    end

    context "at the boundary: live key before wipe" do
      it "reports wiped? as false and returns a usable peer key" do
        key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate
        key.wiped?.should be_false
        peer.shared_secret(key.public_key).should_not be_nil
      end
    end

    context "just past the boundary: after wipe" do
      it "raises KeyWiped with the exact error message" do
        key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        key.wipe
        error = expect_raises(Beryl::Crypto::KeyWiped) { key.public_key }
        error.message.should eq("this X25519 private key was wiped")
      end
    end
  end

  describe "#shared_secret" do
    it "computes a 32-byte shared secret before wiping" do
      key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key
      shared = key.shared_secret(peer)
      shared.should_not be_nil
      shared.try(&.size).should eq(32)
    end

    context "at the boundary: live key agreeing with a valid peer key" do
      it "matches the peer's reciprocal shared secret" do
        alice = Beryl::Crypto::V1::X25519::PrivateKey.generate
        bob = Beryl::Crypto::V1::X25519::PrivateKey.generate
        shared = alice.shared_secret(bob.public_key)
        shared.should_not be_nil
        shared.should eq(bob.shared_secret(alice.public_key))
      end
    end

    context "just past the boundary: after wipe" do
      it "raises KeyWiped both directly and through Beryl::Crypto.agree_on_shared_secret" do
        key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key
        key.wipe
        error = expect_raises(Beryl::Crypto::KeyWiped) { key.shared_secret(peer) }
        error.message.should eq("this X25519 private key was wiped")
        expect_key_wiped("this X25519 private key was wiped") do
          Beryl::Crypto.agree_on_shared_secret(key, peer)
        end
      end
    end
  end

  describe "#dup" do
    it "returns an independent copy with identical key bytes" do
      original = Beryl::Crypto::V1::X25519::PrivateKey.generate
      duplicate = original.dup
      duplicate.to_slice.should eq(original.to_slice)
    end

    context "at the boundary: duplicating before wiping either copy" do
      it "keeps an independent scalar in dup so wiping either copy leaves the other intact" do
        original = Beryl::Crypto::V1::X25519::PrivateKey.generate
        duplicate = original.dup
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key
        expected = original.shared_secret(peer)
        expected.should_not be_nil

        original.wipe
        original.wiped?.should be_true
        original.to_slice.all?(&.zero?).should be_true
        duplicate.wiped?.should be_false
        duplicate.shared_secret(peer).should eq(expected)

        second_original = Beryl::Crypto::V1::X25519::PrivateKey.generate
        second_duplicate = second_original.dup
        second_expected = second_original.shared_secret(peer)
        second_expected.should_not be_nil

        second_duplicate.wipe
        second_duplicate.wiped?.should be_true
        second_original.wiped?.should be_false
        second_original.shared_secret(peer).should eq(second_expected)
      end
    end

    context "just past the boundary: duplicating after wipe" do
      it "raises KeyWiped with the exact error message" do
        key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        key.wipe
        error = expect_raises(Beryl::Crypto::KeyWiped) { key.dup }
        error.message.should eq("this X25519 private key was wiped")
      end
    end
  end
end

{% for entry in [
                  {Beryl::Crypto::V1::P256, "P-256", Beryl::Crypto::V1::SHA256, 32},
                  {Beryl::Crypto::V1::P384, "P-384", Beryl::Crypto::V1::SHA384, 48},
                ] %}
  describe {{ entry[0] }}::PrivateKey do
    describe "#wipe" do
      it "signs, signs with explicit nonce, and agrees on a shared secret before wiping" do
        key = {{ entry[0] }}::PrivateKey.generate
        peer = {{ entry[0] }}::PrivateKey.generate.public_key
        digest = {{ entry[2] }}.digest("before wipe")
        nonce = Bytes.new({{ entry[3] }}) { |index| index == {{ entry[3] }} - 1 ? 7_u8 : 0_u8 }
        key.wiped?.should be_false
        key.sign("before wipe").should_not be_empty
        key.sign_with_nonce(digest, nonce).should_not be_empty
        key.shared_secret(peer).size.should eq({{ entry[3] }})
      end

      context "at the boundary: duplicating before wiping" do
        it "keeps an independent scalar in dup so wiping either copy leaves the other intact" do
          original = {{ entry[0] }}::PrivateKey.generate
          duplicate = original.dup
          peer = {{ entry[0] }}::PrivateKey.generate.public_key
          expected = original.shared_secret(peer)

          original.wipe
          original.wiped?.should be_true
          duplicate.wiped?.should be_false
          duplicate.shared_secret(peer).should eq(expected)
          duplicate.sign("duplicate still works").should_not be_empty

          second_original = {{ entry[0] }}::PrivateKey.generate
          second_duplicate = second_original.dup
          second_expected = second_original.shared_secret(peer)

          second_duplicate.wipe
          second_duplicate.wiped?.should be_true
          second_original.wiped?.should be_false
          second_original.shared_secret(peer).should eq(second_expected)
          second_original.sign("original still works").should_not be_empty
        end
      end

      context "just past the boundary: using or duplicating after wiping" do
        it "zeros to_slice and raises KeyWiped on sign, sign_digest, sign_with_nonce, shared_secret, and dup" do
          key = {{ entry[0] }}::PrivateKey.generate
          peer = {{ entry[0] }}::PrivateKey.generate.public_key
          digest = {{ entry[2] }}.digest("after wipe")
          nonce = Bytes.new({{ entry[3] }}) { |index| index == {{ entry[3] }} - 1 ? 7_u8 : 0_u8 }

          key.wipe
          key.wiped?.should be_true
          key.to_slice.all?(&.zero?).should be_true

          error = expect_raises(Beryl::Crypto::KeyWiped) { key.sign("after wipe") }
          error.message.should eq("this #{{{ entry[1] }}} private key was wiped")

          expect_key_wiped("this #{{{ entry[1] }}} private key was wiped") { key.sign_digest(digest, {{ entry[2] }}) }
          expect_key_wiped("this #{{{ entry[1] }}} private key was wiped") { key.sign_with_nonce(digest, nonce) }
          expect_key_wiped("this #{{{ entry[1] }}} private key was wiped") { key.shared_secret(peer) }
          expect_key_wiped("this #{{{ entry[1] }}} private key was wiped") { key.dup }
        end
      end
    end
  end
{% end %}

describe Beryl::TLS::CertifiedKey do
  describe "#sign" do
    it "signs TLS CertificateVerify content with a live P-256 key" do
      authority = TestCertificateAuthority::Authority.new("CertifiedKey Wipe Root")
      issued = authority.issue
      certified = Beryl::TLS::CertifiedKey.new(issued.list_of_certificates, issued.private_key)
      signature = certified.sign(Beryl::TLS::SignatureScheme::EcdsaSecp256r1Sha256, "verify".to_slice, Beryl::TLS::HandshakeRandomness.new)
      signature.should_not be_empty
    end

    context "at the boundary: live certified P-256 key" do
      it "verifies the signature produced before the private key is wiped" do
        authority = TestCertificateAuthority::Authority.new("CertifiedKey Wipe Root")
        issued = authority.issue
        key = issued.private_key
        key.should be_a(Beryl::Crypto::V1::P256::PrivateKey)
        if key.is_a?(Beryl::Crypto::V1::P256::PrivateKey)
          certified = Beryl::TLS::CertifiedKey.new(issued.list_of_certificates, key)
          content = "handshake transcript".to_slice
          signature = certified.sign(Beryl::TLS::SignatureScheme::EcdsaSecp256r1Sha256, content, Beryl::TLS::HandshakeRandomness.new)
          key.public_key.verify(content, signature).should be_true
        end
      end
    end

    context "just past the boundary: underlying P-256 key wiped" do
      it "propagates KeyWiped when signing after the private key is wiped" do
        authority = TestCertificateAuthority::Authority.new("CertifiedKey Wipe Root")
        issued = authority.issue
        key = issued.private_key
        key.should be_a(Beryl::Crypto::V1::P256::PrivateKey)
        if key.is_a?(Beryl::Crypto::V1::P256::PrivateKey)
          certified = Beryl::TLS::CertifiedKey.new(issued.list_of_certificates, key)
          key.wipe

          error = expect_raises(Beryl::Crypto::KeyWiped) do
            certified.sign(Beryl::TLS::SignatureScheme::EcdsaSecp256r1Sha256, "verify".to_slice, Beryl::TLS::HandshakeRandomness.new)
          end
          error.message.should eq("this P-256 private key was wiped")
        end
      end
    end
  end
end

{% for entry in [
                  {Beryl::Crypto::V1::MLKEM768, "ML-KEM-768"},
                  {Beryl::Crypto::V1::MLKEM1024, "ML-KEM-1024"},
                ] %}
  describe {{ entry[0] }}::DecapsulationKey do
    describe "#wipe" do
      it "decapsulates a valid ciphertext before wiping" do
        key = {{ entry[0] }}::DecapsulationKey.generate
        encapsulation = key.encapsulation_key.encapsulate
        key.wiped?.should be_false
        key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
      end

      context "at the boundary: live key before wipe" do
        it "returns a 64-byte seed copy for a seed-derived key" do
          key = {{ entry[0] }}::DecapsulationKey.generate
          seed = key.seed
          seed.should_not be_nil
          seed.try(&.size).should eq(64)
        end
      end

      context "just past the boundary: decapsulating after wiping" do
        it "clears seed and raises KeyWiped with exact message" do
          key = {{ entry[0] }}::DecapsulationKey.generate
          encapsulation = key.encapsulation_key.encapsulate
          key.wipe
          key.wiped?.should be_true
          key.seed.should be_nil

          error = expect_raises(Beryl::Crypto::KeyWiped) { key.decapsulate(encapsulation.ciphertext) }
          error.message.should eq("this #{{{ entry[1] }}} decapsulation key was wiped")
        end
      end
    end

    describe "#seed" do
      it "yields the 64-byte seed d || z and wipes the yielded copy before returning" do
        d = Bytes.new(32) { |index| (index + 1).to_u8 }
        z = Bytes.new(32) { |index| (index + 0x41).to_u8 }
        key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)

        yielded_copy = Bytes.empty
        result = key.seed do |seed_bytes|
          yielded_copy = seed_bytes
          seed_bytes.should eq(d + z)
          :captured
        end
        result.should eq(:captured)
        yielded_copy.size.should eq(64)
        yielded_copy.all?(&.zero?).should be_true
      end

      context "at the boundary: expanded-only or wiped key without a seed" do
        it "returns nil without yielding" do
          d = Bytes.new(32) { |index| (index + 1).to_u8 }
          z = Bytes.new(32) { |index| (index + 0x41).to_u8 }
          key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)

          expanded_only = {{ entry[0] }}::DecapsulationKey.new(key.to_slice)
          was_called = false
          expanded_only.seed { was_called = true }.should be_nil
          was_called.should be_false

          key.wipe
          key.seed { was_called = true }.should be_nil
          was_called.should be_false
        end
      end

      context "just past the boundary: block raises while reading the seed copy" do
        it "still wipes the yielded seed copy in ensure" do
          d = Bytes.new(32) { |index| (index + 1).to_u8 }
          z = Bytes.new(32) { |index| (index + 0x41).to_u8 }
          key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)

          raised_copy = Bytes.empty
          error = expect_raises(ArgumentError) do
            key.seed do |seed_bytes|
              raised_copy = seed_bytes
              raise ArgumentError.new("boom")
            end
          end
          error.message.should eq("boom")
          raised_copy.size.should eq(64)
          raised_copy.all?(&.zero?).should be_true
        end
      end
    end

    describe "#decrypts_to_expected_message_for_timing_check?" do
      it "confirms a valid ciphertext and a 1-LSB-flipped invalid ciphertext both decrypt to the same m′ while decapsulation rejects implicitly" do
        d = Bytes.new(32) { |index| (index + 3).to_u8 }
        z = Bytes.new(32) { |index| (index + 0x51).to_u8 }
        message = Bytes.new(32) { |index| (index + 0x21).to_u8 }
        key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)
        encapsulation = key.encapsulation_key.encapsulate(message)
        altered = encapsulation.ciphertext.dup
        altered[0] ^= 1_u8

        key.decrypts_to_expected_message_for_timing_check?(encapsulation.ciphertext, message).should be_true
        key.decrypts_to_expected_message_for_timing_check?(altered, message).should be_true
        key.decapsulate(encapsulation.ciphertext).should eq(encapsulation.shared_secret)
        key.decapsulate(altered).should_not eq(encapsulation.shared_secret)
      end

      context "at the boundary: exact ciphertext size with a non-matching expected message" do
        it "returns false when the decrypted message differs from expected_message" do
          d = Bytes.new(32) { |index| (index + 3).to_u8 }
          z = Bytes.new(32) { |index| (index + 0x51).to_u8 }
          message = Bytes.new(32) { |index| (index + 0x21).to_u8 }
          other = message.dup
          other[0] ^= 1_u8
          key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)
          encapsulation = key.encapsulation_key.encapsulate(message)

          key.decrypts_to_expected_message_for_timing_check?(encapsulation.ciphertext, other).should be_false
        end
      end

      context "just past the boundary: wrong ciphertext lengths and wiped key" do
        it "raises CiphertextSizeMismatch for 0, size - 1, and size + 1 bytes and KeyWiped after wipe" do
          d = Bytes.new(32) { |index| (index + 3).to_u8 }
          z = Bytes.new(32) { |index| (index + 0x51).to_u8 }
          message = Bytes.new(32) { |index| (index + 0x21).to_u8 }
          key = {{ entry[0] }}::DecapsulationKey.from_seed(d, z)
          encapsulation = key.encapsulation_key.encapsulate(message)
          expected_size = {{ entry[0] }}::CIPHERTEXT_SIZE

          {0, expected_size - 1, expected_size + 1}.each do |bad_size|
            error = expect_raises(Beryl::Crypto::CiphertextSizeMismatch) do
              key.decrypts_to_expected_message_for_timing_check?(Bytes.new(bad_size), message)
            end
            error.message.should eq("an #{{{ entry[1] }}} ciphertext is #{expected_size} bytes, not #{bad_size}")
          end

          key.wipe
          expect_key_wiped("this #{{{ entry[1] }}} decapsulation key was wiped") do
            key.decrypts_to_expected_message_for_timing_check?(encapsulation.ciphertext, message)
          end
        end
      end
    end
  end
{% end %}

describe Beryl::TLS::KeyExchange do
  describe "#shared_secret" do
    it "derives a shared secret from a live exchange before wiping" do
      exchange : Beryl::TLS::KeyExchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
      peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
      exchange.shared_secret(peer).size.should eq(32)
    end

    context "at the boundary: live exchange before wipe" do
      it "reports wiped? as false" do
        exchange : Beryl::TLS::KeyExchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: wiped exchange" do
      it "raises KeyWiped when shared_secret or public_key_bytes is called" do
        exchange : Beryl::TLS::KeyExchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
        exchange.wipe
        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(peer) }
        error.message.should eq("this X25519 key exchange was wiped")
      end
    end
  end
end

describe Beryl::TLS::X25519Exchange do
  describe "#shared_secret" do
    it "produces public_key_bytes and shared_secret before wiping" do
      exchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
      peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
      exchange.public_key_bytes.size.should eq(32)
      exchange.shared_secret(peer).size.should eq(32)
    end

    context "at the boundary: live exchange state" do
      it "reports wiped? as false before wipe" do
        exchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: using a wiped exchange" do
      it "raises KeyWiped on public_key_bytes and shared_secret" do
        exchange = Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
        exchange.wipe
        exchange.wiped?.should be_true

        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(peer) }
        error.message.should eq("this X25519 key exchange was wiped")
        expect_key_wiped("this X25519 key exchange was wiped") { exchange.public_key_bytes }
      end

      it "keeps duplicated exchanges consistent when either copy is wiped" do
        peer = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
        assert_exchange_dup_shares_wipe_state(peer, "this X25519 key exchange was wiped") do
          Beryl::TLS::X25519Exchange.new(Beryl::Crypto::V1::X25519::PrivateKey.generate)
        end
      end
    end
  end
end

describe Beryl::TLS::Secp256r1Exchange do
  describe "#shared_secret" do
    it "produces public_key_bytes and shared_secret before wiping" do
      exchange = Beryl::TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
      peer = Beryl::Crypto::V1::P256::PrivateKey.generate.public_key.to_uncompressed
      exchange.public_key_bytes.size.should eq(65)
      exchange.shared_secret(peer).size.should eq(32)
    end

    context "at the boundary: live exchange state" do
      it "reports wiped? as false before wipe" do
        exchange = Beryl::TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: using a wiped exchange" do
      it "raises KeyWiped on public_key_bytes and shared_secret" do
        exchange = Beryl::TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        peer = Beryl::Crypto::V1::P256::PrivateKey.generate.public_key.to_uncompressed
        exchange.wipe
        exchange.wiped?.should be_true

        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(peer) }
        error.message.should eq("this Secp256r1 key exchange was wiped")
        expect_key_wiped("this Secp256r1 key exchange was wiped") { exchange.public_key_bytes }
      end

      it "keeps duplicated exchanges consistent when either copy is wiped" do
        peer = Beryl::Crypto::V1::P256::PrivateKey.generate.public_key.to_uncompressed
        assert_exchange_dup_shares_wipe_state(peer, "this Secp256r1 key exchange was wiped") do
          Beryl::TLS::Secp256r1Exchange.new(Beryl::Crypto::V1::P256::PrivateKey.generate)
        end
      end
    end
  end
end

describe Beryl::TLS::Secp384r1Exchange do
  describe "#shared_secret" do
    it "produces public_key_bytes and shared_secret before wiping" do
      exchange = Beryl::TLS::Secp384r1Exchange.new(Beryl::Crypto::V1::P384::PrivateKey.generate)
      peer = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
      exchange.public_key_bytes.size.should eq(97)
      exchange.shared_secret(peer).size.should eq(48)
    end

    context "at the boundary: live exchange state" do
      it "reports wiped? as false before wipe" do
        exchange = Beryl::TLS::Secp384r1Exchange.new(Beryl::Crypto::V1::P384::PrivateKey.generate)
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: using a wiped exchange" do
      it "raises KeyWiped on public_key_bytes and shared_secret" do
        exchange = Beryl::TLS::Secp384r1Exchange.new(Beryl::Crypto::V1::P384::PrivateKey.generate)
        peer = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
        exchange.wipe
        exchange.wiped?.should be_true

        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(peer) }
        error.message.should eq("this Secp384r1 key exchange was wiped")
        expect_key_wiped("this Secp384r1 key exchange was wiped") { exchange.public_key_bytes }
      end

      it "keeps duplicated exchanges consistent when either copy is wiped" do
        peer = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
        assert_exchange_dup_shares_wipe_state(peer, "this Secp384r1 key exchange was wiped") do
          Beryl::TLS::Secp384r1Exchange.new(Beryl::Crypto::V1::P384::PrivateKey.generate)
        end
      end
    end
  end
end

describe Beryl::TLS::X25519MLKEM768Exchange do
  describe "#wiped?" do
    it "reports false while both component keys are live" do
      exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
        Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
        Beryl::Crypto::V1::X25519::PrivateKey.generate,
      )
      exchange.wiped?.should be_false
    end

    context "at the boundary: live exchange before wipe" do
      it "stays false until wipe or either component key is wiped" do
        exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
          Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
          Beryl::Crypto::V1::X25519::PrivateKey.generate,
        )
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: after wiping the exchange" do
      it "reports true and refuses subsequent use with KeyWiped" do
        exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
          Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
          Beryl::Crypto::V1::X25519::PrivateKey.generate,
        )
        exchange.wipe
        exchange.wiped?.should be_true
        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.public_key_bytes }
        error.message.should eq("this X25519MLKEM768 key exchange was wiped")
      end
    end
  end

  describe "#shared_secret" do
    it "produces public_key_bytes and derives the shared secret before wiping" do
      kem_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      exchange = Beryl::TLS::X25519MLKEM768Exchange.new(kem_key, x25519_key)
      exchange.public_key_bytes.size.should eq(Beryl::TLS::X25519MLKEM768Exchange::CLIENT_KEY_EXCHANGE_BYTESIZE)
      encap = kem_key.encapsulation_key.encapsulate
      peer_x25519 = Beryl::Crypto::V1::X25519::PrivateKey.generate.public_key.to_slice
      exchange.shared_secret(encap.ciphertext + peer_x25519).size.should eq(64)
    end

    context "at the boundary: live exchange state" do
      it "reports wiped? as false before wipe" do
        exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
          Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
          Beryl::Crypto::V1::X25519::PrivateKey.generate,
        )
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: using a wiped exchange" do
      it "raises KeyWiped on public_key_bytes and shared_secret" do
        exchange = Beryl::TLS::X25519MLKEM768Exchange.new(
          Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
          Beryl::Crypto::V1::X25519::PrivateKey.generate,
        )
        server_share = Bytes.new(Beryl::TLS::X25519MLKEM768Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
        exchange.wipe
        exchange.wiped?.should be_true

        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(server_share) }
        error.message.should eq("this X25519MLKEM768 key exchange was wiped")
        expect_key_wiped("this X25519MLKEM768 key exchange was wiped") { exchange.public_key_bytes }
      end

      it "keeps duplicated exchanges consistent when either copy or either underlying key is wiped" do
        server_share = Bytes.new(Beryl::TLS::X25519MLKEM768Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
        assert_exchange_dup_shares_wipe_state(server_share, "this X25519MLKEM768 key exchange was wiped") do
          Beryl::TLS::X25519MLKEM768Exchange.new(
            Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate,
            Beryl::Crypto::V1::X25519::PrivateKey.generate,
          )
        end

        kem_only_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
        x25519_live_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        kem_wiped_exchange = Beryl::TLS::X25519MLKEM768Exchange.new(kem_only_key, x25519_live_key)
        kem_only_key.wipe
        kem_wiped_exchange.wiped?.should be_true
        expect_key_wiped("this X25519MLKEM768 key exchange was wiped") { kem_wiped_exchange.public_key_bytes }
        expect_key_wiped("this X25519MLKEM768 key exchange was wiped") { kem_wiped_exchange.shared_secret(server_share) }

        kem_live_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
        x25519_only_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        x25519_wiped_exchange = Beryl::TLS::X25519MLKEM768Exchange.new(kem_live_key, x25519_only_key)
        x25519_only_key.wipe
        x25519_wiped_exchange.wiped?.should be_true
        expect_key_wiped("this X25519MLKEM768 key exchange was wiped") { x25519_wiped_exchange.public_key_bytes }
        expect_key_wiped("this X25519MLKEM768 key exchange was wiped") { x25519_wiped_exchange.shared_secret(server_share) }
      end
    end
  end
end

describe Beryl::TLS::MLKEM1024Exchange do
  describe "#shared_secret" do
    it "produces public_key_bytes and derives the shared secret before wiping" do
      kem_key = Beryl::Crypto::V1::MLKEM1024::DecapsulationKey.generate
      exchange = Beryl::TLS::MLKEM1024Exchange.new(kem_key)
      exchange.public_key_bytes.size.should eq(Beryl::TLS::MLKEM1024Exchange::CLIENT_KEY_EXCHANGE_BYTESIZE)
      encap = kem_key.encapsulation_key.encapsulate
      exchange.shared_secret(encap.ciphertext).should eq(encap.shared_secret)
    end

    context "at the boundary: live exchange state" do
      it "reports wiped? as false before wipe" do
        exchange = Beryl::TLS::MLKEM1024Exchange.new(Beryl::Crypto::V1::MLKEM1024::DecapsulationKey.generate)
        exchange.wiped?.should be_false
      end
    end

    context "just past the boundary: using a wiped exchange" do
      it "raises KeyWiped on public_key_bytes and shared_secret" do
        exchange = Beryl::TLS::MLKEM1024Exchange.new(Beryl::Crypto::V1::MLKEM1024::DecapsulationKey.generate)
        server_share = Bytes.new(Beryl::TLS::MLKEM1024Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
        exchange.wipe
        exchange.wiped?.should be_true

        error = expect_raises(Beryl::Crypto::KeyWiped) { exchange.shared_secret(server_share) }
        error.message.should eq("this MLKEM1024 key exchange was wiped")
        expect_key_wiped("this MLKEM1024 key exchange was wiped") { exchange.public_key_bytes }
      end

      it "keeps duplicated exchanges consistent when either copy is wiped" do
        server_share = Bytes.new(Beryl::TLS::MLKEM1024Exchange::SERVER_KEY_EXCHANGE_BYTESIZE)
        assert_exchange_dup_shares_wipe_state(server_share, "this MLKEM1024 key exchange was wiped") do
          Beryl::TLS::MLKEM1024Exchange.new(Beryl::Crypto::V1::MLKEM1024::DecapsulationKey.generate)
        end
      end
    end
  end
end

describe Beryl::TLS::ClientHandshake do
  describe "#perform" do
    it "completes a handshake and wipes its ephemeral shares in ensure" do
      randomness = TlsHarness::FixedRandomness.new
      mlkem_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
      hybrid_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      standalone_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      randomness.list_of_mlkem768_keys << mlkem_key
      randomness.list_of_x25519_keys << hybrid_x25519_key
      randomness.list_of_x25519_keys << standalone_x25519_key

      client_context = TlsHarness.client_context
      client_context.randomness = randomness
      TlsHarness.connect(TlsHarness.server_context, client_context) do |client, server|
        client.should be_a(Beryl::TLS::Socket::Client)
        server.should be_a(Beryl::TLS::Socket::Server)
      end

      mlkem_key.wiped?.should be_true
      hybrid_x25519_key.wiped?.should be_true
      standalone_x25519_key.wiped?.should be_true
    end

    context "at the boundary: rejected cached session tickets taken before compatibility checks" do
      it "wipes the resumption PSK immediately on rejection before the ClientHello is written, while keeping an accepted ticket live until handshake exit" do
        # 1. Incompatible cipher suite hash (AES-256-GCM / SHA-384 ticket on SHA-256-only client context).
        hash_context = TlsHarness.client_context
        hash_context.list_of_cipher_suites = [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256]
        hash_ticket, hash_psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384,
          verifier: hash_context.certificate_verifier,
        )
        hash_context.session_cache.store(hash_ticket)
        hash_io = WriteObservingIO.new(hash_psk)
        hash_error = expect_raises(IO::EOFError) do
          Beryl::TLS::Socket::Client.new(hash_io, hash_context, hostname: "localhost")
        end
        hash_error.message.should eq("End of file reached")
        hash_io.saw_write?.should be_true
        hash_io.observed_all_zero_during_write?.should be_true
        hash_psk.all?(&.zero?).should be_true

        # 2. Incompatible certificate verifier (ticket came from a different verifier instance).
        verifier_context = TlsHarness.client_context
        other_verifier = Beryl::TLS::InsecureVerifier.new
        verifier_ticket, verifier_psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256,
          verifier: other_verifier,
        )
        verifier_context.session_cache.store(verifier_ticket)
        verifier_io = WriteObservingIO.new(verifier_psk)
        verifier_error = expect_raises(IO::EOFError) do
          Beryl::TLS::Socket::Client.new(verifier_io, verifier_context, hostname: "localhost")
        end
        verifier_error.message.should eq("End of file reached")
        verifier_io.saw_write?.should be_true
        verifier_io.observed_all_zero_during_write?.should be_true
        verifier_psk.all?(&.zero?).should be_true

        # 3. Incompatible CNSA 2.0 requirement (non-CNSA ticket on a CNSA 2.0 client context).
        cnsa_context = TlsHarness.client_context
        cnsa_context.require_cnsa_2_profile
        cnsa_ticket, cnsa_psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_256_GCM_SHA384,
          verifier: cnsa_context.certificate_verifier,
          is_cnsa_2: false,
        )
        cnsa_context.session_cache.store(cnsa_ticket)
        cnsa_io = WriteObservingIO.new(cnsa_psk)
        cnsa_error = expect_raises(IO::EOFError) do
          Beryl::TLS::Socket::Client.new(cnsa_io, cnsa_context, hostname: "localhost")
        end
        cnsa_error.message.should eq("End of file reached")
        cnsa_io.saw_write?.should be_true
        cnsa_io.observed_all_zero_during_write?.should be_true
        cnsa_psk.all?(&.zero?).should be_true

        # Control: an accepted ticket remains live while ClientHello is written and is wiped when the handshake ends.
        accepted_context = TlsHarness.client_context
        accepted_ticket, accepted_psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256,
          verifier: accepted_context.certificate_verifier,
        )
        accepted_context.session_cache.store(accepted_ticket)
        accepted_io = WriteObservingIO.new(accepted_psk)
        accepted_error = expect_raises(IO::EOFError) do
          Beryl::TLS::Socket::Client.new(accepted_io, accepted_context, hostname: "localhost")
        end
        accepted_error.message.should eq("End of file reached")
        accepted_io.saw_write?.should be_true
        accepted_io.observed_all_zero_during_write?.should be_false
        accepted_psk.all?(&.zero?).should be_true
      end
    end

    context "just past the boundary: writing the first ClientHello raises IO::Error" do
      it "wipes both the first ClientHello key shares and an accepted ticket's resumption PSK immediately" do
        randomness = TlsHarness::FixedRandomness.new
        mlkem_key = Beryl::Crypto::V1::MLKEM768::DecapsulationKey.generate
        hybrid_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        standalone_x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        randomness.list_of_mlkem768_keys << mlkem_key
        randomness.list_of_x25519_keys << hybrid_x25519_key
        randomness.list_of_x25519_keys << standalone_x25519_key

        client_context = TlsHarness.client_context
        client_context.randomness = randomness
        accepted_ticket, accepted_psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256,
          verifier: client_context.certificate_verifier,
        )
        client_context.session_cache.store(accepted_ticket)

        error = expect_raises(IO::Error) do
          Beryl::TLS::Socket::Client.new(WriteFailingIO.new, client_context, hostname: "localhost")
        end
        error.message.should eq("simulated ClientHello write failure")

        mlkem_key.wiped?.should be_true
        mlkem_key.to_slice[0, 1152].all?(&.zero?).should be_true
        hybrid_x25519_key.wiped?.should be_true
        hybrid_x25519_key.to_slice.all?(&.zero?).should be_true
        standalone_x25519_key.wiped?.should be_true
        standalone_x25519_key.to_slice.all?(&.zero?).should be_true
        accepted_psk.all?(&.zero?).should be_true
      end
    end
  end

  describe "#complete" do
    it "completes a handshake from an externally supplied offer and wipes its key exchange" do
      server_context = TlsHarness.server_context
      client_context = TlsHarness.client_context
      client_io, server_io = UNIXSocket.pair
      server_io.read_timeout = 2.seconds

      server_result = Channel(Beryl::TLS::Socket::Server | Exception).new(1)
      spawn do
        server_result.send(Beryl::TLS::Socket::Server.new(server_io, server_context, sync_close: true))
      rescue error
        server_io.close unless server_io.closed?
        server_result.send(error)
      end

      x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
      exchange = Beryl::TLS::X25519Exchange.new(x25519_key)
      client_hello = Beryl::TLS::Messages::ClientHello.new(
        Random::Secure.random_bytes(32),
        Bytes.empty,
        [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value],
        [
          Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::ServerName.value, Beryl::TLS::Messages::ExtensionCodec.encode_server_name("localhost")),
          Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SupportedGroups.value, Beryl::TLS::Messages::ExtensionCodec.encode_u16_list([Beryl::TLS::NamedGroup::X25519.value])),
          Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SignatureAlgorithms.value, Beryl::TLS::Messages::ExtensionCodec.encode_u16_list([Beryl::TLS::SignatureScheme::EcdsaSecp256r1Sha256.value])),
          Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::KeyShare.value, Beryl::TLS::Messages::ExtensionCodec.encode_client_key_shares([
            Beryl::TLS::Messages::ExtensionCodec::KeyShareEntry.new(Beryl::TLS::NamedGroup::X25519.value, exchange.public_key_bytes),
          ])),
          Beryl::TLS::Messages::Extension.new(Beryl::TLS::ExtensionType::SupportedVersions.value, Beryl::TLS::Messages::ExtensionCodec.encode_client_supported_versions([Beryl::TLS::ProtocolVersion::TLS_1_3])),
        ]
      )
      message = client_hello.encode
      begin
        record_layer = Beryl::TLS::RecordLayer.new(client_io)
        record_layer.write_handshake(message, legacy_record_version: Beryl::TLS::ProtocolVersion::TLS_1_0)
        record_layer.flush

        offer = Beryl::TLS::ClientHandshake::Offer.new(client_hello, message, [exchange] of Beryl::TLS::KeyExchange, nil)
        outcome = Beryl::TLS::ClientHandshake.new(record_layer, client_context, "localhost").complete(offer)
        outcome.cipher_suite.should eq(Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256)
        x25519_key.wiped?.should be_true
        x25519_key.to_slice.all?(&.zero?).should be_true
      ensure
        client_io.close unless client_io.closed?
        server = server_result.receive
        server.close if server.is_a?(Beryl::TLS::Socket::Server) && !server.closed?
      end
    end

    context "at the boundary: externally supplied offer with no session ticket" do
      it "registers and wipes the offer's key exchange when reading ServerHello hits EOF" do
        client_context = TlsHarness.client_context
        x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        exchange = Beryl::TLS::X25519Exchange.new(x25519_key)
        client_hello = Beryl::TLS::Messages::ClientHello.new(
          Bytes.new(32, 0x11_u8), Bytes.empty, [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value], [] of Beryl::TLS::Messages::Extension
        )
        offer = Beryl::TLS::ClientHandshake::Offer.new(client_hello, client_hello.encode, [exchange] of Beryl::TLS::KeyExchange, nil)
        handshake = Beryl::TLS::ClientHandshake.new(Beryl::TLS::RecordLayer.new(IO::Memory.new), client_context, "localhost")
        error = expect_raises(IO::EOFError) { handshake.complete(offer) }
        error.message.should eq("End of file reached")
        x25519_key.wiped?.should be_true
        x25519_key.to_slice.all?(&.zero?).should be_true
      end
    end

    context "just past the boundary: externally supplied offer with a session ticket hits EOF before ServerHello" do
      it "wipes both the offer's key exchange and session ticket PSK in ensure" do
        client_context = TlsHarness.client_context
        x25519_key = Beryl::Crypto::V1::X25519::PrivateKey.generate
        exchange = Beryl::TLS::X25519Exchange.new(x25519_key)
        ticket, psk = make_test_session_ticket(
          suite: Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256,
          verifier: client_context.certificate_verifier,
        )
        client_hello = Beryl::TLS::Messages::ClientHello.new(
          Bytes.new(32, 0x22_u8), Bytes.empty, [Beryl::TLS::CipherSuite::TLS_AES_128_GCM_SHA256.value], [] of Beryl::TLS::Messages::Extension
        )
        offer = Beryl::TLS::ClientHandshake::Offer.new(client_hello, client_hello.encode, [exchange] of Beryl::TLS::KeyExchange, ticket)
        handshake = Beryl::TLS::ClientHandshake.new(Beryl::TLS::RecordLayer.new(IO::Memory.new), client_context, "localhost")
        error = expect_raises(IO::EOFError) { handshake.complete(offer) }
        error.message.should eq("End of file reached")
        x25519_key.wiped?.should be_true
        x25519_key.to_slice.all?(&.zero?).should be_true
        psk.all?(&.zero?).should be_true
      end
    end
  end
end
