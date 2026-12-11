require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias TLS = Beryl::TLS
private alias V1 = Beryl::Crypto::V1

# Builds a DER-encoded PKCS #8 PrivateKeyInfo / OneAsymmetricKey for an Ed25519
# key, allowing each spec to vary the version, algorithm parameters, seed
# length, and optional public key [1] field.
private def build_ed25519_pkcs8(
  *,
  version_bytes : Bytes = Bytes[0],
  seed : Bytes = Bytes.new(32, 0x42_u8),
  algorithm_parameters : Bytes? = nil,
  trailing_public_key : Bytes? = nil,
) : Bytes
  algorithm_parts = [DerWriter.object_identifier("1.3.101.112")]
  algorithm_parts << algorithm_parameters if algorithm_parameters
  algorithm = DerWriter.element(0x30_u8, DerWriter.concat(algorithm_parts))
  private_key_octet = DerWriter.octet_string(DerWriter.octet_string(seed))

  fields = [
    DerWriter.element(0x02_u8, version_bytes),
    algorithm,
    private_key_octet,
  ]
  if public_key = trailing_public_key
    fields << DerWriter.element(0x81_u8, Bytes[0] + public_key)
  end
  DerWriter.element(0x30_u8, DerWriter.concat(fields))
end

# Builds a DER-encoded SEC 1 ECPrivateKey for P-256 with the given *version*.
private def build_sec1_ec_private_key(version : Int32, private_key : V1::P256::PrivateKey) : Bytes
  DerWriter.sequence(
    DerWriter.small_integer(version),
    DerWriter.octet_string(private_key.to_slice),
    DerWriter.context(0, DerWriter.object_identifier("1.2.840.10045.3.1.7")),
  )
end

# Builds a DER-encoded PKCS #1 RSAPrivateKey from a 2048-bit Wycheproof key
# with the given *version*.
private def build_pkcs1_rsa_private_key(version : Int32) : Bytes
  test_file = Wycheproof::TestFile(Wycheproof::RsaSignatureTestGroup).from_json(
    VectorFile.read("wycheproof/rsa_pkcs1_2048_sig_gen_test.json")
  )
  components = RsaKeyComponents.from_wycheproof(test_file.list_of_test_groups.first.private_key)
  DerWriter.sequence(
    DerWriter.small_integer(version),
    DerWriter.integer(components.modulus),
    DerWriter.integer(components.public_exponent),
    DerWriter.integer(components.private_exponent),
    DerWriter.integer(components.first_prime),
    DerWriter.integer(components.second_prime),
    DerWriter.integer(components.first_prime_exponent),
    DerWriter.integer(components.second_prime_exponent),
    DerWriter.integer(components.coefficient),
  )
end

# Builds a signed v2 X.509 CRL under *authority* listing *revoked_serials*.
private def build_signed_crl(
  authority : TestCertificateAuthority::Authority,
  revoked_serials : Array(Bytes),
  *,
  this_update : Time = Time.utc - 1.hour,
  next_update : Time = Time.utc + 1.day,
) : Certificates::CertificateRevocationList
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  tbs_parts = [
    DerWriter.small_integer(1), # v2
    algorithm,
    TestCertificateAuthority.name(authority.common_name),
    TestCertificateAuthority.time(this_update),
    TestCertificateAuthority.time(next_update),
  ]
  unless revoked_serials.empty?
    entries = revoked_serials.map do |serial|
      DerWriter.sequence(DerWriter.integer(serial), TestCertificateAuthority.time(this_update))
    end
    tbs_parts << DerWriter.element(0x30_u8, DerWriter.concat(entries))
  end
  crl_number_ext = TestCertificateAuthority.extension("2.5.29.20", false, DerWriter.small_integer(1))
  tbs_parts << DerWriter.context(0, DerWriter.sequence(crl_number_ext))
  tbs = DerWriter.element(0x30_u8, DerWriter.concat(tbs_parts))
  signature = authority.private_key.sign(tbs)
  der = DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
  Certificates::CertificateRevocationList.new(der)
end

# A TLS verifier that enforces CRLs through `ChainVerification` and maps
# failures with `CertificateVerifier.alert_for` (RFC 8446 §6.2).
private class RevocationCheckingVerifier < TLS::CertificateVerifier
  def initialize(@trust_store : Certificates::TrustStore, @revocation_lists : Array(Certificates::CertificateRevocationList))
  end

  def verify_chain(chain : Array(Certificates::Certificate), hostname : String?) : Nil
    leaf = chain.first? || raise TLS::CertificateRejected.new("the server sent no certificate", TLS::AlertDescription::DecodeError)
    identity = hostname.try { |name| Certificates::ServiceIdentity.new(name) }
    Certificates::ChainVerification.new(@trust_store).verify(
      leaf, chain[1..],
      identity: identity,
      list_of_revocation_lists: @revocation_lists,
      required_key_usage: Certificates::KeyUsage::DigitalSignature,
    )
  rescue failure : Certificates::VerificationFailed
    raise TLS::CertificateRejected.new("the certificate chain did not verify: #{failure.message}", TLS::CertificateVerifier.alert_for(failure))
  end
end

describe "Beryl::Certificates ServiceIdentity, PrivateKeyFile, and TLS alert mapping limits" do
  describe "ServiceIdentity DNS name length limits (RFC 1035 §2.3.4, RFC 9525 §6.1, CERT-34)" do
    it "accepts 1-byte and 253-byte names and refuses empty and 254-byte names" do
      Certificates::ServiceIdentity.new("a").domain_name.should eq("a")

      # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
      longest_valid = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 61)
      longest_valid.bytesize.should eq(253)
      Certificates::ServiceIdentity.new(longest_valid).domain_name.should eq(longest_valid)
      Certificates::ServiceIdentity.new(longest_valid + ".").domain_name.should eq(longest_valid)

      # One step below: empty string.
      expect_raises(ArgumentError, /\A"" is neither an IP address nor a DNS name in A-label form\z/) do
        Certificates::ServiceIdentity.new("")
      end

      # One step above: 254 bytes.
      too_long = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 62)
      too_long.bytesize.should eq(254)
      expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
        Certificates::ServiceIdentity.new(too_long)
      end

      Certificates::ServiceIdentity.domain_name_matches?(longest_valid, longest_valid).should be_true
      Certificates::ServiceIdentity.domain_name_matches?(too_long, too_long).should be_false
    end
  end

  describe "ServiceIdentity DNS label length and hyphen limits (RFC 1035 §2.3.4, RFC 9525 §6.1, CERT-35)" do
    it "accepts 1-byte and 63-byte labels and refuses 64-byte, empty, leading-hyphen, and trailing-hyphen labels" do
      Certificates::ServiceIdentity.new("a.example").domain_name.should eq("a.example")

      max_label = ("a" * 63) + ".example"
      Certificates::ServiceIdentity.new(max_label).domain_name.should eq(max_label)

      too_long_label = ("a" * 64) + ".example"
      [too_long_label, "a..b", "-a.example", "a-.example"].each do |invalid|
        expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
          Certificates::ServiceIdentity.new(invalid)
        end
      end
    end
  end

  describe "ServiceIdentity IPv4 octet range limits (RFC 9525 §6.4, CERT-36)" do
    it "accepts 0.0.0.0 and 255.255.255.255 and refuses octet 256, wrong part counts, 4-digit octets, and leading zeros" do
      Certificates::ServiceIdentity.parse_ip_address("0.0.0.0").should eq(Bytes[0, 0, 0, 0])
      Certificates::ServiceIdentity.parse_ip_address("255.255.255.255").should eq(Bytes[255, 255, 255, 255])

      ["256.0.0.1", "1.2.3", "1.2.3.4.5", "1234.0.0.1", "01.2.3.4"].each do |invalid|
        Certificates::ServiceIdentity.parse_ip_address(invalid).should be_nil
        expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
          Certificates::ServiceIdentity.new(invalid)
        end
      end
    end
  end

  describe "ServiceIdentity IPv6 text length and hex-group limits (RFC 4291 §2.2, CERT-37)" do
    it "accepts :: (2 chars) and the 45-char embedded-IPv4 form, and refuses 46 chars, 5-hex-digit groups, and double ::" do
      Certificates::ServiceIdentity.parse_ip_address("::").should eq(Bytes.new(16, 0_u8))

      longest_ipv6 = "0000:0000:0000:0000:0000:ffff:255.255.255.255"
      longest_ipv6.size.should eq(45)
      parsed = Certificates::ServiceIdentity.parse_ip_address(longest_ipv6)
      parsed.should eq(Bytes[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 255, 255, 255, 255])

      # One step above 45 chars (46 chars).
      too_long = "00000:0000:0000:0000:0000:ffff:255.255.255.255"
      too_long.size.should eq(46)
      Certificates::ServiceIdentity.parse_ip_address(too_long).should be_nil

      # 5-hex-digit group well under 45 chars, and two "::" runs.
      Certificates::ServiceIdentity.parse_ip_address("00001::1").should be_nil
      Certificates::ServiceIdentity.parse_ip_address("1::2::3").should be_nil
    end
  end

  describe "PrivateKeyFile PKCS #8 version limits (RFC 5208 §5, RFC 5958 §2, CERT-38)" do
    it "accepts version 0 and version 1 (with public key [1]) and refuses version -1 and version 2" do
      seed = Bytes.new(32) { |i| (i + 1).to_u8 }
      expected = V1::Ed25519::SigningKey.new(seed)

      key_v0 = Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[0], seed: seed))
      if key_v0.is_a?(V1::Ed25519::SigningKey)
        key_v0.verification_key.to_slice.should eq(expected.verification_key.to_slice)
      else
        fail "expected Ed25519::SigningKey, got #{key_v0.class}"
      end

      key_v1 = Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(
        version_bytes: Bytes[1], seed: seed, trailing_public_key: expected.verification_key.to_slice))
      if key_v1.is_a?(V1::Ed25519::SigningKey)
        key_v1.verification_key.to_slice.should eq(expected.verification_key.to_slice)
      else
        fail "expected Ed25519::SigningKey, got #{key_v1.class}"
      end

      # One step below: -1 (two's complement 0xFF).
      expect_raises(Certificates::UnsupportedKey, /\APKCS #8 version -1\z/) do
        Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[0xFF], seed: seed))
      end

      # One step above: 2.
      expect_raises(Certificates::UnsupportedKey, /\APKCS #8 version 2\z/) do
        Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[2], seed: seed))
      end
    end
  end

  describe "PrivateKeyFile SEC 1 ECPrivateKey version limits (RFC 5915 §3, CERT-39)" do
    it "accepts version 1 and refuses version 0 and version 2" do
      private_key = V1::P256::PrivateKey.generate

      parsed = Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(1, private_key))
      if parsed.is_a?(V1::P256::PrivateKey)
        parsed.public_key.to_uncompressed.should eq(private_key.public_key.to_uncompressed)
      else
        fail "expected P256::PrivateKey, got #{parsed.class}"
      end

      expect_raises(Certificates::UnsupportedKey, /\AECPrivateKey version 0\z/) do
        Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(0, private_key))
      end
      expect_raises(Certificates::UnsupportedKey, /\AECPrivateKey version 2\z/) do
        Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(2, private_key))
      end
    end
  end

  describe "PrivateKeyFile Ed25519 seed length and parameters limits (RFC 8410 §7, CERT-40)" do
    it "accepts a 32-byte seed without parameters and refuses 31-byte, 33-byte, and parameterized keys" do
      valid = Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(32, 0x33_u8)))
      valid.should be_a(V1::Ed25519::SigningKey)

      expect_raises(Certificates::UnsupportedKey, /\Aan Ed25519 key of 31 bytes\z/) do
        Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(31, 0x33_u8)))
      end
      expect_raises(Certificates::UnsupportedKey, /\Aan Ed25519 key of 33 bytes\z/) do
        Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(33, 0x33_u8)))
      end
      expect_raises(Certificates::UnsupportedKey, /\Aan Ed25519 key with algorithm parameters\z/) do
        Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(
          seed: Bytes.new(32, 0x33_u8), algorithm_parameters: Bytes[0x05, 0x00]))
      end
    end
  end

  describe "PrivateKeyFile RSA PKCS #1 version and trailing-byte limits (RFC 8017 Appendix A.1.2, CERT-41)" do
    it "accepts version 0, refuses version 1 (UnsupportedKey), and refuses trailing bytes (MalformedCertificate)" do
      valid_der = build_pkcs1_rsa_private_key(0)
      Certificates::PrivateKeyFile.read_rsa_der(valid_der).should be_a(V1::RSA::PrivateKey)

      expect_raises(Certificates::UnsupportedKey, /\Aan RSA key with more than two primes\z/) do
        Certificates::PrivateKeyFile.read_rsa_der(build_pkcs1_rsa_private_key(1))
      end

      expect_raises(Certificates::MalformedCertificate, /\Athe RSA key is malformed: 1 bytes follow the last element \(at byte #{valid_der.size}\)\z/) do
        Certificates::PrivateKeyFile.read_rsa_der(valid_der + Bytes[0x00])
      end
    end
  end

  describe "TLS verification failure to alert mapping (RFC 8446 §6.2, CERT-45)" do
    it "maps every FailureReason to its RFC 8446 §6.2 alert description" do
      Certificates::FailureReason.each do |reason|
        expected_alert = case reason
                         when Certificates::FailureReason::LeafExpiredOrNotYetValid
                           TLS::AlertDescription::CertificateExpired
                         when Certificates::FailureReason::NoTrustedPath
                           TLS::AlertDescription::UnknownCa
                         when Certificates::FailureReason::Revoked
                           TLS::AlertDescription::CertificateRevoked
                         else
                           TLS::AlertDescription::BadCertificate
                         end
        failure = Certificates::VerificationFailed.new(reason, "test")
        TLS::CertificateVerifier.alert_for(failure).should eq(expected_alert)
      end
    end

    it "completes a handshake with a CRL revoking another serial and ends with certificate_revoked when the leaf serial is listed" do
      authority = TestCertificateAuthority::Authority.new("CRL Handshake Test Root")
      server_context = TLS::Context::Server.new
      server_context.certified_key = authority.issue
      leaf_serial = server_context.certified_key.list_of_certificates.first.serial_number

      other_serial = leaf_serial.dup
      other_serial[other_serial.size - 1] ^= 0x01_u8
      other_crl = build_signed_crl(authority, [other_serial])

      # Valid: CRL lists a different serial -> handshake completes.
      ok_client_context = TLS::Context::Client.new
      ok_client_context.certificate_verifier = RevocationCheckingVerifier.new(authority.trust_store, [other_crl])
      TlsHarness.connect(server_context, ok_client_context) do |client_result, server_result|
        raise client_result if client_result.is_a?(Exception)
        raise server_result if server_result.is_a?(Exception)
      end

      # Refused: CRL lists the leaf's serial -> client sends certificate_revoked.
      revoking_crl = build_signed_crl(authority, [leaf_serial])
      revoked_client_context = TLS::Context::Client.new
      revoked_client_context.certificate_verifier = RevocationCheckingVerifier.new(authority.trust_store, [revoking_crl])
      TlsHarness.connect(server_context, revoked_client_context) do |client_result, server_result|
        if client_result.is_a?(TLS::CertificateRejected)
          client_result.alert_description.should eq(TLS::AlertDescription::CertificateRevoked)
        else
          fail "expected Beryl::TLS::CertificateRejected, got #{client_result.inspect}"
        end
        if server_result.is_a?(TLS::PeerAlert)
          server_result.alert_description.should eq(TLS::AlertDescription::CertificateRevoked)
        else
          fail "expected Beryl::TLS::PeerAlert, got #{server_result.inspect}"
        end
      end
    end
  end
end
