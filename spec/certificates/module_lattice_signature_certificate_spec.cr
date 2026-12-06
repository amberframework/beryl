require "../spec_helper"
require "../support/tls_harness"

# ML-DSA in X.509 (RFC 9881): public keys, signatures, key usage and
# private key files. The first group runs the examples of RFC 9881
# Appendix C, read from the RFC's own text (pinned by sha256 in
# spec/vectors/manifest.json): nine private keys in the three formats,
# three public keys, three self-signed certificates and three private keys
# that are inconsistent on purpose. The second group runs chains this
# suite's test authority issues.
private module Rfc9881Examples
  alias Certificates = Beryl::Certificates
  alias V1 = Beryl::Crypto::V1

  # The PEM blocks of the RFC, in the order it prints them, each line
  # stripped of the RFC's indentation.
  class_getter list_of_blocks : Array(Beryl::Encoding::PEM::Block) do
    unindented = VectorFile.read("rfc/rfc9881.txt").each_line.map(&.strip).join("\n")
    Beryl::Encoding::PEM.decode_blocks(unindented, largest_text_bytesize: unindented.bytesize)
  end

  def self.blocks_labeled(label : String) : Array(Bytes)
    list_of_blocks.select { |block| block.label == label }.map(&.bytes)
  end

  # The signature algorithm id-ml-dsa-NN, by the last arc of its identifier.
  def self.signature_algorithm(last_arc : String) : Certificates::SignatureAlgorithm
    encoded = DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.#{last_arc}"))
    Certificates::SignatureAlgorithm.read(Beryl::Encoding::DER::Reader.new(encoded))
  end

  def self.pem(label : String, bytes : Bytes) : String
    Beryl::Encoding::PEM.encode(bytes, label: label)
  end

  # The encoded verification key of *key*, whichever parameter set it is.
  def self.verification_key_bytes(key : Certificates::SigningKey) : Bytes
    case key
    when V1::MLDSA44::SigningKey then key.verification_key.to_slice
    when V1::MLDSA65::SigningKey then key.verification_key.to_slice
    when V1::MLDSA87::SigningKey then key.verification_key.to_slice
    else                              raise "not an ML-DSA key"
    end
  end
end

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1
private alias KeyKind = TestCertificateAuthority::KeyKind

# A leaf for localhost with an ML-DSA-65 key and the key usage bits
# *key_usage* (a DER BIT STRING's contents), issued by *authority*.
private def leaf_with_key_usage(authority : TestCertificateAuthority::Authority, key_usage : Bytes) : Certificates::Certificate
  authority.issue(KeyKind::MlDsa65, key_usage: key_usage).list_of_certificates.first
end

private def failure_of(&) : Certificates::VerificationFailed
  expect_raises(Certificates::VerificationFailed) { yield }
end

describe "ML-DSA in certificates (RFC 9881)" do
  context "the examples of RFC 9881 Appendix C" do
    it "finds every example in the RFC's text" do
      Rfc9881Examples.blocks_labeled("PRIVATE KEY").size.should eq(12)
      Rfc9881Examples.blocks_labeled("PUBLIC KEY").size.should eq(3)
      Rfc9881Examples.blocks_labeled("CERTIFICATE").size.should eq(3)
    end

    it "reads the three public keys (C.2) as keys of their parameter sets" do
      list_of_keys = Rfc9881Examples.blocks_labeled("PUBLIC KEY").map { |bytes| Certificates::SubjectPublicKeyInfo.from_der(bytes) }
      list_of_keys.map(&.algorithm).should eq([Certificates::ObjectIdentifiers::ML_DSA_44, Certificates::ObjectIdentifiers::ML_DSA_65, Certificates::ObjectIdentifiers::ML_DSA_87])
      list_of_keys.map(&.key_bytes.size).should eq([1312, 1952, 2592])
      list_of_keys[0].verification_key.should be_a(V1::MLDSA44::VerificationKey)
      list_of_keys[1].verification_key.should be_a(V1::MLDSA65::VerificationKey)
      list_of_keys[2].verification_key.should be_a(V1::MLDSA87::VerificationKey)
      list_of_keys.all?(&.ml_dsa?).should be_true
    end

    it "verifies the three self-signed certificates (C.3) under their own keys, and under no other" do
      list_of_certificates = Rfc9881Examples.blocks_labeled("CERTIFICATE").map { |bytes| Certificates::Certificate.new(bytes) }
      list_of_public_keys = Rfc9881Examples.blocks_labeled("PUBLIC KEY")
      list_of_schemes = [Certificates::SignatureAlgorithm::Scheme::MlDsa44, Certificates::SignatureAlgorithm::Scheme::MlDsa65, Certificates::SignatureAlgorithm::Scheme::MlDsa87]
      list_of_certificates.each_with_index do |certificate, index|
        certificate.subject_public_key_info.encoded.should eq(list_of_public_keys[index])
        certificate.signature_algorithm.scheme.should eq(list_of_schemes[index])
        key = certificate.subject_public_key_info.verification_key || fail "the key of example #{index} was not read"
        certificate.signed_by?(key).should be_true

        other_key = list_of_certificates[(index + 1) % 3].subject_public_key_info.verification_key || fail "no key"
        certificate.signed_by?(other_key).should be_false

        altered = certificate.encoded.dup
        altered[altered.size - 1] ^= 1_u8
        Certificates::Certificate.new(altered).signed_by?(key).should be_false
      end
    end

    it "reads each private key (C.1) in the seed, expanded and both formats to the key of C.2" do
      list_of_private_keys = Rfc9881Examples.blocks_labeled("PRIVATE KEY")
      list_of_public_keys = Rfc9881Examples.blocks_labeled("PUBLIC KEY").map { |bytes| Certificates::SubjectPublicKeyInfo.from_der(bytes).key_bytes }
      3.times do |parameter_set|
        3.times do |format|
          key = Certificates::PrivateKeyFile.read_der(list_of_private_keys[3 * parameter_set + format])
          Rfc9881Examples.verification_key_bytes(key).should eq(list_of_public_keys[parameter_set])
        end
      end
      Certificates::PrivateKeyFile.read_der(list_of_private_keys[0]).should be_a(V1::MLDSA44::SigningKey)
      Certificates::PrivateKeyFile.read_der(list_of_private_keys[3]).should be_a(V1::MLDSA65::SigningKey)
      Certificates::PrivateKeyFile.read_der(list_of_private_keys[6]).should be_a(V1::MLDSA87::SigningKey)
    end

    it "keeps the seed of a key read from the seed or both format, and not of one read from the expanded format" do
      list_of_private_keys = Rfc9881Examples.blocks_labeled("PRIVATE KEY")
      seed = Bytes.new(32) { |index| index.to_u8 }
      from_seed = Certificates::PrivateKeyFile.read_der(list_of_private_keys[6]).should be_a(V1::MLDSA87::SigningKey)
      from_expanded = Certificates::PrivateKeyFile.read_der(list_of_private_keys[7]).should be_a(V1::MLDSA87::SigningKey)
      from_both = Certificates::PrivateKeyFile.read_der(list_of_private_keys[8]).should be_a(V1::MLDSA87::SigningKey)
      from_seed.seed.should eq(seed)
      from_both.seed.should eq(seed)
      from_expanded.seed.should be_nil
      from_expanded.to_slice.should eq(from_seed.to_slice)
    end

    it "reads a private key through the PEM reader a TLS context uses" do
      pem = Rfc9881Examples.pem("PRIVATE KEY", Rfc9881Examples.blocks_labeled("PRIVATE KEY")[6])
      Certificates.read_private_key(pem).should be_a(V1::MLDSA87::SigningKey)
    end

    it "refuses the three inconsistent private keys (C.4)" do
      list_of_bad_keys = Rfc9881Examples.blocks_labeled("PRIVATE KEY")[9, 3]
      # 1: both formats, and the expanded key is not the one the seed gives.
      error = expect_raises(Certificates::MalformedCertificate) { Certificates::PrivateKeyFile.read_der(list_of_bad_keys[0]) }
      error.message.to_s.should contain("RFC 9881 §8.2")
      # 2: an expanded key whose tr is not the hash of its public key.
      # 3: an expanded key whose t₀ is not the one s₁ and s₂ determine.
      list_of_bad_keys[1, 2].each do |bad_key|
        error = expect_raises(Certificates::UnsupportedKey) { Certificates::PrivateKeyFile.read_der(bad_key) }
        error.message.to_s.should contain("t₀ or tr")
      end
    end
  end

  context "encodings" do
    it "refuses an ML-DSA public key with algorithm parameters (RFC 9881 §2)" do
      key = V1::MLDSA44::SigningKey.generate.verification_key.to_slice
      with_null = DerWriter.sequence(
        DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.17"), DerWriter.element(0x05_u8, Bytes.empty)),
        DerWriter.element(0x03_u8, Bytes[0] + key))
      info = Certificates::SubjectPublicKeyInfo.from_der(with_null)
      info.verification_key.should be_nil
      info.unusable_key_reason.to_s.should contain("no algorithm parameters")
    end

    it "refuses an ML-DSA public key of another parameter set's size" do
      key = V1::MLDSA44::SigningKey.generate.verification_key.to_slice
      info = Certificates::SubjectPublicKeyInfo.from_der(TestCertificateAuthority.ml_dsa_public_key_info("2.16.840.1.101.3.4.3.18", key))
      info.verification_key.should be_nil
      info.unusable_key_reason.to_s.should contain("1952")
    end

    it "refuses an ML-DSA public key of every length but its parameter set's own" do
      {"2.16.840.1.101.3.4.3.17" => 1312, "2.16.840.1.101.3.4.3.18" => 1952, "2.16.840.1.101.3.4.3.19" => 2592}.each do |identifier, key_bytesize|
        {0, 1, 32, key_bytesize - 1, key_bytesize + 1, 1312, 1952, 2592, 2 * key_bytesize}.each do |bytesize|
          next if bytesize == key_bytesize
          info = Certificates::SubjectPublicKeyInfo.from_der(TestCertificateAuthority.ml_dsa_public_key_info(identifier, Random::Secure.random_bytes(bytesize)))
          info.verification_key.should be_nil
          info.unusable_key_reason.to_s.should contain(key_bytesize.to_s)
        end
        info = Certificates::SubjectPublicKeyInfo.from_der(TestCertificateAuthority.ml_dsa_public_key_info(identifier, Random::Secure.random_bytes(key_bytesize)))
        info.verification_key.should_not be_nil
      end
    end

    it "refuses an ML-DSA public key whose BIT STRING has unused bits" do
      key = V1::MLDSA87::SigningKey.generate.verification_key.to_slice
      with_unused_bits = DerWriter.sequence(DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.19")), DerWriter.element(0x03_u8, Bytes[4] + key))
      info = begin
        Certificates::SubjectPublicKeyInfo.from_der(with_unused_bits)
      rescue Beryl::Error
        nil
      end
      info.try(&.verification_key).should be_nil
    end

    it "does not verify a certificate signature of any length but its parameter set's own, under any parameter set but the key's" do
      message = Random::Secure.random_bytes(300)
      {% for set in [44, 65, 87] %}
        begin
          signing_key = V1::MLDSA{{ set }}::SigningKey.generate
          key = signing_key.verification_key
          signature = signing_key.sign(message)
          algorithm = Rfc9881Examples.signature_algorithm({{ {44 => "17", 65 => "18", 87 => "19"}[set] }})
          algorithm.verify(key, message, signature).should be_true
          size = V1::MLDSA{{ set }}::SIGNATURE_SIZE
          {0, 1, size - 1, size + 1, 2420, 3309, 4627, 2 * size}.each do |bytesize|
            next if bytesize == size
            candidate = Bytes.new(bytesize)
            signature[0, {bytesize, size}.min].copy_to(candidate)
            algorithm.verify(key, message, candidate).should be_false
          end
          {% for other in [44, 65, 87] %}
            {% if other != set %}
              Rfc9881Examples.signature_algorithm({{ {44 => "17", 65 => "18", 87 => "19"}[other] }}).verify(key, message, signature).should be_false
            {% end %}
          {% end %}
          # A signature made with a context string is not a certificate
          # signature (RFC 9881 §3: the context is empty).
          algorithm.verify(key, message, signing_key.sign(message, "tls".to_slice)).should be_false
        end
      {% end %}
    end

    it "does not verify with a signature algorithm that carries parameters" do
      with_null = DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.19"), DerWriter.element(0x05_u8, Bytes.empty))
      algorithm = Certificates::SignatureAlgorithm.read(Beryl::Encoding::DER::Reader.new(with_null))
      algorithm.supported?.should be_false
      absent = DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.19"))
      Certificates::SignatureAlgorithm.read(Beryl::Encoding::DER::Reader.new(absent)).scheme.should eq(Certificates::SignatureAlgorithm::Scheme::MlDsa87)
    end

    it "refuses a private key in none of the three forms, and a seed of the wrong size" do
      algorithm = DerWriter.sequence(DerWriter.object_identifier("2.16.840.1.101.3.4.3.17"))
      as_integer = DerWriter.sequence(DerWriter.small_integer(0), algorithm, DerWriter.octet_string(DerWriter.small_integer(5)))
      expect_raises(Certificates::MalformedCertificate) { Certificates::PrivateKeyFile.read_der(as_integer) }
      short_seed = DerWriter.sequence(DerWriter.small_integer(0), algorithm, DerWriter.octet_string(DerWriter.element(0x80_u8, Bytes.new(31))))
      expect_raises(Certificates::UnsupportedKey) { Certificates::PrivateKeyFile.read_der(short_seed) }
    end
  end

  context "chains" do
    {KeyKind::MlDsa44, KeyKind::MlDsa65, KeyKind::MlDsa87}.each do |key_kind|
      it "verifies a leaf and an authority that both hold #{key_kind} keys" do
        authority = TestCertificateAuthority::Authority.new(key_kind: key_kind)
        certified_key = authority.issue(key_kind)
        path = Certificates::ChainVerification.new(authority.trust_store).verify(
          certified_key.list_of_certificates.first,
          identity: Certificates::ServiceIdentity.new("localhost"),
          required_key_usage: Certificates::KeyUsage::DigitalSignature)
        path.size.should eq(2)
      end
    end

    it "verifies an ML-DSA-87 leaf under a P-256 authority and a P-256 leaf under an ML-DSA-87 authority" do
      classical = TestCertificateAuthority::Authority.new
      leaf = classical.issue(KeyKind::MlDsa87).list_of_certificates.first
      Certificates::ChainVerification.new(classical.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(2)

      post_quantum = TestCertificateAuthority::Authority.new(key_kind: KeyKind::MlDsa87)
      leaf = post_quantum.issue(KeyKind::P256).list_of_certificates.first
      Certificates::ChainVerification.new(post_quantum.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(2)
    end

    it "finds no path when the leaf's signature is by another authority's ML-DSA key of the same name" do
      authority = TestCertificateAuthority::Authority.new(key_kind: KeyKind::MlDsa65)
      impostor = TestCertificateAuthority::Authority.new(key_kind: KeyKind::MlDsa65)
      leaf = impostor.issue(KeyKind::MlDsa65).list_of_certificates.first
      failure = failure_of { Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")) }
      failure.reason.should eq(Certificates::FailureReason::NoTrustedPath)
    end
  end

  context "key usage (RFC 9881 §5)" do
    it "accepts an ML-DSA leaf whose key usage is digitalSignature" do
      authority = TestCertificateAuthority::Authority.new
      leaf = leaf_with_key_usage(authority, Bytes[7, 0x80])
      Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(2)
    end

    it "refuses an ML-DSA leaf whose key usage names keyEncipherment or keyAgreement beside digitalSignature" do
      authority = TestCertificateAuthority::Authority.new
      # digitalSignature + keyEncipherment (bits 0 and 2), then
      # digitalSignature + keyAgreement (bits 0 and 4).
      {Bytes[5, 0xA0], Bytes[3, 0x88]}.each do |key_usage|
        leaf = leaf_with_key_usage(authority, key_usage)
        failure = failure_of { Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")) }
        failure.reason.should eq(Certificates::FailureReason::LeafProfileViolation)
        failure.message.to_s.should contain("RFC 9881 §5")
      end
    end

    it "refuses an ML-DSA leaf whose key usage names no signing use" do
      authority = TestCertificateAuthority::Authority.new
      # keyEncipherment alone (bit 2).
      leaf = leaf_with_key_usage(authority, Bytes[5, 0x20])
      failure = failure_of { Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")) }
      failure.message.to_s.should contain("RFC 9881 §5")
    end

    it "leaves the key usage of a P-256 leaf to the rules it had: keyAgreement beside digitalSignature is accepted" do
      authority = TestCertificateAuthority::Authority.new
      leaf = authority.issue(KeyKind::P256, key_usage: Bytes[3, 0x88]).list_of_certificates.first
      Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(2)
    end
  end
end
