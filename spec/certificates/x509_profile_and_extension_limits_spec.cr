require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias TLS = Beryl::TLS
private alias V1 = Beryl::Crypto::V1

private def expect_verification_failed(reason : Certificates::FailureReason, message : Regex, &) : Nil
  error = expect_raises(Certificates::VerificationFailed, message) { yield }
  error.reason.should eq(reason)
end

# Builds a DER certificate signed by *signer*, allowing each spec to customize
# the version field, raw serial bytes, unique identifier, extensions block, and
# validity timestamps.
private def build_custom_certificate(
  *,
  issuer_name : String,
  subject_name : String,
  subject_public_key_info : Bytes,
  signer : V1::P256::PrivateKey,
  version_element : Bytes? = DerWriter.context(0, DerWriter.small_integer(2)),
  raw_serial_bytes : Bytes = Bytes[0x01],
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
  issuer_unique_id : Bytes? = nil,
  extensions_element : Bytes? = nil,
) : Bytes
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  tbs_parts = [] of Bytes
  tbs_parts << version_element if version_element
  tbs_parts << DerWriter.element(0x02_u8, raw_serial_bytes)
  tbs_parts << algorithm
  tbs_parts << TestCertificateAuthority.name(issuer_name)
  tbs_parts << DerWriter.sequence(TestCertificateAuthority.time(not_before), TestCertificateAuthority.time(not_after))
  tbs_parts << TestCertificateAuthority.name(subject_name)
  tbs_parts << subject_public_key_info
  tbs_parts << issuer_unique_id if issuer_unique_id
  tbs_parts << extensions_element if extensions_element

  tbs = DerWriter.element(0x30_u8, DerWriter.concat(tbs_parts))
  signature = signer.sign(tbs)
  DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
end

# Builds a CA certificate (root or intermediate) with optional pathLenConstraint
# and nameConstraints.
private def build_ca_certificate(
  *,
  common_name : String,
  issuer_name : String,
  subject_key : V1::P256::PrivateKey,
  issuer_key : V1::P256::PrivateKey,
  path_length : Int32? = nil,
  name_constraints_value : Bytes? = nil,
  is_self_signed : Bool = false,
) : Certificates::Certificate
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  ski = TestCertificateAuthority.key_identifier(spki)
  bc_parts = [DerWriter.element(0x01_u8, Bytes[0xFF])]
  bc_parts << DerWriter.small_integer(path_length) if path_length
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, DerWriter.concat(bc_parts))),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(ski)),
  ]
  unless is_self_signed
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  if nc = name_constraints_value
    extensions << TestCertificateAuthority.extension("2.5.29.30", true, nc)
  end
  der = build_custom_certificate(
    issuer_name: issuer_name,
    subject_name: common_name,
    subject_public_key_info: spki,
    signer: issuer_key,
    raw_serial_bytes: Bytes[0x01, 0x02],
    extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, DerWriter.concat(extensions))),
  )
  Certificates::Certificate.new(der)
end

# Builds a leaf certificate signed by *issuer_key* for *issuer_name* with
# customizable extensions, serial, and validity.
private def build_leaf_certificate(
  *,
  issuer_name : String,
  issuer_key : V1::P256::PrivateKey,
  raw_serial_bytes : Bytes = Bytes[0x01],
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
  san_extension : Bytes? = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))),
  eku_extension : Bytes? = TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
  key_usage_bytes : Bytes = Bytes[7, 0x80],
) : Certificates::Certificate
  leaf_key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
  ski = TestCertificateAuthority.key_identifier(spki)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, key_usage_bytes)),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki))),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(ski)),
  ]
  extensions << eku_extension if eku_extension
  extensions << san_extension if san_extension

  der = build_custom_certificate(
    issuer_name: issuer_name,
    subject_name: "localhost",
    subject_public_key_info: spki,
    signer: issuer_key,
    raw_serial_bytes: raw_serial_bytes,
    not_before: not_before,
    not_after: not_after,
    extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, DerWriter.concat(extensions))),
  )
  Certificates::Certificate.new(der)
end

describe "Beryl::Certificates RFC 5280 certificate profile and extension limits" do
  describe "Certificate version parsing and profile check (RFC 5280 §4.1.2.1, CERT-15)" do
    it "parses implicit v1, explicit v2 and v3, refuses explicit v1 and v4+, and refuses v2 in path validation" do
      authority = TestCertificateAuthority::Authority.new("Version Test Root")
      leaf_key = V1::P256::PrivateKey.generate
      spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)

      v1_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v1.example",
        subject_public_key_info: spki, signer: authority.private_key, version_element: nil,
      )
      Certificates::Certificate.new(v1_der).version.should eq(1)

      v2_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v2.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
      )
      v2_cert = Certificates::Certificate.new(v2_der)
      v2_cert.version.should eq(2)

      v3_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v3.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(2)),
      )
      Certificates::Certificate.new(v3_der).version.should eq(3)

      explicit_v1 = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "bad.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(0)),
      )
      expect_raises(Certificates::MalformedCertificate, /an explicit version 1/) do
        Certificates::Certificate.new(explicit_v1)
      end

      explicit_v4 = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "bad.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(3)),
      )
      expect_raises(Certificates::MalformedCertificate, /a certificate version other than v1, v2 or v3/) do
        Certificates::Certificate.new(explicit_v4)
      end

      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /version 2; certificates must be version 3/) do
        Certificates::ChainVerification.new(authority.trust_store).verify(v2_cert)
      end
    end
  end

  describe "Certificate serial number limits (RFC 5280 §4.1.2.2, CERT-16)" do
    it "accepts 1 and 20 octets of magnitude (with 0x00 sign byte) and refuses 0, negative, and 21 octets" do
      authority = TestCertificateAuthority::Authority.new("Serial Test Root")
      verifier = Certificates::ChainVerification.new(authority.trust_store)
      identity = Certificates::ServiceIdentity.new("localhost")

      # Smallest valid: 1 (0x01).
      smallest = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x01])
      verifier.verify(smallest, identity: identity).size.should eq(2)

      # Largest valid: 20 octets with high bit set (21 DER bytes with leading 0x00 sign byte).
      largest_serial = Bytes[0x00] + Bytes.new(20, 0xFF_u8)
      largest = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: largest_serial)
      verifier.verify(largest, identity: identity).size.should eq(2)

      # Zero serial -> LeafProfileViolation.
      zero = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x00])
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /a serial number of zero/) do
        verifier.verify(zero, identity: identity)
      end

      # Negative serial -> LeafProfileViolation.
      negative = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x80])
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /a negative serial number/) do
        verifier.verify(negative, identity: identity)
      end

      # 21 octets of magnitude -> LeafProfileViolation.
      too_long_serial = Bytes[0x01] + Bytes.new(20, 0x00_u8)
      too_long = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: too_long_serial)
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /a serial number longer than 20 bytes/) do
        verifier.verify(too_long, identity: identity)
      end
    end
  end

  describe "Certificate validity window inclusive edges (RFC 5280 §4.1.2.5, CERT-17)" do
    it "accepts notBefore, notAfter, and notAfter + 0.5 s, and refuses notBefore - 1 s and notAfter + 1 s with LeafExpiredOrNotYetValid / certificate_expired" do
      authority = TestCertificateAuthority::Authority.new("Validity Test Root")
      now = Time.unix(Time.utc.to_unix)
      not_before = now + 1.hour
      not_after = now + 2.hours
      leaf = build_leaf_certificate(
        issuer_name: authority.common_name, issuer_key: authority.private_key,
        not_before: not_before, not_after: not_after,
      )
      verifier = Certificates::ChainVerification.new(authority.trust_store)
      identity = Certificates::ServiceIdentity.new("localhost")

      verifier.verify(leaf, identity: identity, time: not_before).size.should eq(2)
      verifier.verify(leaf, identity: identity, time: not_after).size.should eq(2)
      verifier.verify(leaf, identity: identity, time: not_after + 500.milliseconds).size.should eq(2)

      [not_before - 1.second, not_after + 1.second].each do |outside_time|
        expect_verification_failed(Certificates::FailureReason::LeafExpiredOrNotYetValid, /is not valid at/) do
          verifier.verify(leaf, identity: identity, time: outside_time)
        end

        tls_verifier = TLS::WebPkiVerifier.new(authority.trust_store, time_source: -> { outside_time })
        error = expect_raises(TLS::CertificateRejected) { tls_verifier.verify_chain([leaf], "localhost") }
        error.alert_description.should eq(TLS::AlertDescription::CertificateExpired)
      end
    end
  end

  describe "Certificate extensions uniqueness, non-empty list, and version gating (RFC 5280 §4.1, §4.1.2.8-9, §4.2, CERT-18, CERT-19)" do
    it "parses 1 extension on v3 and unique identifier on v2, and refuses duplicate extensions, empty extensions, v2 extensions, and v1 unique identifier" do
      authority = TestCertificateAuthority::Authority.new("Extensions Test Root")
      leaf_key = V1::P256::PrivateKey.generate
      spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
      key_usage = TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80]))

      # Smallest valid: v3 with 1 extension.
      one_ext_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "ok.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
      )
      Certificates::Certificate.new(one_ext_der).list_of_extensions.size.should eq(1)

      # Duplicate keyUsage (2.5.29.15) -> MalformedCertificate.
      dup_ext_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "dup.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage, key_usage)),
      )
      expect_raises(Certificates::MalformedCertificate, /the extension 2\.5\.29\.15 appears twice \(RFC 5280 §4\.2\)/) do
        Certificates::Certificate.new(dup_ext_der)
      end

      # Empty [3] extensions list -> MalformedCertificate.
      empty_ext_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "empty.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, Bytes.empty)),
      )
      expect_raises(Certificates::MalformedCertificate, /an empty extensions list/) do
        Certificates::Certificate.new(empty_ext_der)
      end

      # Extensions on a v2 certificate -> MalformedCertificate.
      v2_with_ext_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v2ext.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
      )
      expect_raises(Certificates::MalformedCertificate, /extensions in a certificate older than version 3/) do
        Certificates::Certificate.new(v2_with_ext_der)
      end

      # Unique identifier on v2 parses; unique identifier on v1 is refused.
      uid = DerWriter.element(0x81_u8, Bytes[0, 0xAA])
      v2_uid_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v2uid.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
        issuer_unique_id: uid,
      )
      Certificates::Certificate.new(v2_uid_der).version.should eq(2)

      v1_uid_der = build_custom_certificate(
        issuer_name: authority.common_name, subject_name: "v1uid.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: nil,
        issuer_unique_id: uid,
      )
      expect_raises(Certificates::MalformedCertificate, /a unique identifier in a version 1 certificate/) do
        Certificates::Certificate.new(v1_uid_der)
      end
    end
  end

  describe "basicConstraints pathLenConstraint limits (RFC 5280 §4.2.1.9, CERT-20)" do
    it "enforces pathLen 0 and 1 at exact edges and refuses negative pathLen at parse" do
      identity = Certificates::ServiceIdentity.new("localhost")

      # pathLen = 0: 0 intermediates accepted; 1 intermediate refused.
      root0_key = V1::P256::PrivateKey.generate
      root0 = build_ca_certificate(common_name: "Root PathLen 0", issuer_name: "Root PathLen 0",
        subject_key: root0_key, issuer_key: root0_key, path_length: 0, is_self_signed: true)
      leaf0 = build_leaf_certificate(issuer_name: "Root PathLen 0", issuer_key: root0_key)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root0])).verify(leaf0, identity: identity).size.should eq(2)

      int0_key = V1::P256::PrivateKey.generate
      int0 = build_ca_certificate(common_name: "Int Below 0", issuer_name: "Root PathLen 0",
        subject_key: int0_key, issuer_key: root0_key)
      leaf_below_int0 = build_leaf_certificate(issuer_name: "Int Below 0", issuer_key: int0_key)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /allows 0 intermediates below it, the path has 1/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root0])).verify(leaf_below_int0, [int0], identity: identity)
      end

      # pathLen = 1: 1 intermediate accepted; 2 intermediates refused.
      root1_key = V1::P256::PrivateKey.generate
      root1 = build_ca_certificate(common_name: "Root PathLen 1", issuer_name: "Root PathLen 1",
        subject_key: root1_key, issuer_key: root1_key, path_length: 1, is_self_signed: true)
      int1_key = V1::P256::PrivateKey.generate
      int1 = build_ca_certificate(common_name: "Int 1", issuer_name: "Root PathLen 1",
        subject_key: int1_key, issuer_key: root1_key)
      leaf1 = build_leaf_certificate(issuer_name: "Int 1", issuer_key: int1_key)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root1])).verify(leaf1, [int1], identity: identity).size.should eq(3)

      int2_key = V1::P256::PrivateKey.generate
      int2 = build_ca_certificate(common_name: "Int 2", issuer_name: "Int 1",
        subject_key: int2_key, issuer_key: int1_key)
      leaf2 = build_leaf_certificate(issuer_name: "Int 2", issuer_key: int2_key)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /allows 1 intermediates below it, the path has 2/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root1])).verify(leaf2, [int2, int1], identity: identity)
      end

      # Negative pathLenConstraint (-1 = 0xFF) -> MalformedCertificate at parse.
      neg_bc = DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]), DerWriter.element(0x02_u8, Bytes[0xFF]))
      neg_der = build_custom_certificate(
        issuer_name: "Neg Root", subject_name: "Neg Root",
        subject_public_key_info: TestCertificateAuthority.p256_public_key_info(root0_key.public_key),
        signer: root0_key,
        extensions_element: DerWriter.context(3, DerWriter.sequence(TestCertificateAuthority.extension("2.5.29.19", true, neg_bc))),
      )
      expect_raises(Certificates::MalformedCertificate, /a negative path length constraint/) do
        Certificates::Certificate.new(neg_der)
      end
    end
  end

  describe "keyUsage BIT STRING bit-count limits (RFC 5280 §4.2.1.3, CERT-21)" do
    it "accepts 1, 9, and 16 bits and refuses 0 bits set and 17 bits" do
      authority = TestCertificateAuthority::Authority.new("KeyUsage Test Root")

      # 1 bit (digitalSignature).
      one_bit = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, key_usage_bytes: Bytes[7, 0x80])
      one_bit.key_usage.should eq(Certificates::KeyUsage::DigitalSignature)

      # 9 bits (digitalSignature + decipherOnly: unused=7 on byte 2, bit 8 = 0x80).
      nine_bits = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, key_usage_bytes: Bytes[7, 0x80, 0x80])
      nine_bits.key_usage.should eq(Certificates::KeyUsage::DigitalSignature | Certificates::KeyUsage::DecipherOnly)

      # 16 bits (2 content bytes, 0 unused bits; bits 9..15 ignored).
      sixteen_bits = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, key_usage_bytes: Bytes[0, 0x80, 0x00])
      sixteen_bits.key_usage.should eq(Certificates::KeyUsage::DigitalSignature)

      # 17 bits (3 content bytes, 7 unused bits) -> refused.
      expect_raises(Certificates::MalformedCertificate, /a key usage with more than 9 bits/) do
        build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, key_usage_bytes: Bytes[7, 0x80, 0x00, 0x00])
      end

      # 0 bits set -> refused.
      expect_raises(Certificates::MalformedCertificate, /a key usage with no bit set \(RFC 5280 §4\.2\.1\.3\)/) do
        build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, key_usage_bytes: Bytes[7, 0x00])
      end
    end
  end

  describe "extendedKeyUsage and subjectAltName non-empty limits (RFC 5280 §4.2.1.6, §4.2.1.12, CERT-22, CERT-23)" do
    it "accepts 1 EKU purpose and 1 SAN dNSName, and refuses empty EKU, empty SAN, and missing SAN" do
      authority = TestCertificateAuthority::Authority.new("EKU SAN Test Root")
      verifier = Certificates::ChainVerification.new(authority.trust_store)
      identity = Certificates::ServiceIdentity.new("localhost")

      # Valid: 1 EKU purpose (serverAuth) and 1 SAN dNSName.
      valid_leaf = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key)
      verifier.verify(valid_leaf, identity: identity).size.should eq(2)

      # Empty EKU -> LeafProfileViolation.
      empty_eku = build_leaf_certificate(
        issuer_name: authority.common_name, issuer_key: authority.private_key,
        eku_extension: TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.element(0x30_u8, Bytes.empty)),
      )
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /an extended key usage extension with no purpose/) do
        verifier.verify(empty_eku, identity: identity)
      end

      # Empty SAN -> LeafProfileViolation at verification (or MalformedCertificate at parse).
      empty_san = build_leaf_certificate(
        issuer_name: authority.common_name, issuer_key: authority.private_key,
        san_extension: TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.element(0x30_u8, Bytes.empty)),
      )
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /a subject alternative name extension with no name/) do
        verifier.verify(empty_san, identity: identity)
      end

      # Missing SAN for server authentication -> LeafProfileViolation.
      no_san = build_leaf_certificate(
        issuer_name: authority.common_name, issuer_key: authority.private_key,
        san_extension: nil,
      )
      expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, /no subject alternative name/) do
        verifier.verify(no_san, identity: identity)
      end
    end
  end

  describe "iPAddress name constraint length and mask limits (RFC 5280 §4.2.1.10, CERT-24)" do
    it "accepts 8-byte IPv4 and 32-byte IPv6 contiguous masks and refuses 7, 9, 31, 33 bytes and non-contiguous masks" do
      build_ip_nc = ->(ip_constraint : Bytes) : Bytes do
        subtree = DerWriter.sequence(DerWriter.element(0x87_u8, ip_constraint))
        DerWriter.sequence(DerWriter.context(0, subtree))
      end

      # Valid 8-byte IPv4 (127.0.0.0 / 255.0.0.0) and 32-byte IPv6 (::1 / ffff:...:ffff).
      ipv4_constraint = Bytes[127, 0, 0, 0, 255, 0, 0, 0]
      ipv6_constraint = Bytes.new(15, 0_u8) + Bytes[1] + Bytes.new(16, 0xFF_u8)
      [
        {ipv4_constraint, Bytes[127, 0, 0, 1], "127.0.0.1"},
        {ipv6_constraint, Bytes.new(15, 0_u8) + Bytes[1], "::1"},
      ].each do |constraint, leaf_ip, ref_text|
        root_key = V1::P256::PrivateKey.generate
        root = build_ca_certificate(common_name: "NC Root", issuer_name: "NC Root",
          subject_key: root_key, issuer_key: root_key, name_constraints_value: build_ip_nc.call(constraint), is_self_signed: true)
        san = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x87_u8, leaf_ip)))
        leaf = build_leaf_certificate(issuer_name: "NC Root", issuer_key: root_key, san_extension: san)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root]))
          .verify(leaf, identity: Certificates::ServiceIdentity.new(ref_text)).size.should eq(2)
      end

      # One step outside 8 and 32 bytes: 7, 9, 31, 33 bytes -> NoTrustedPath naming length.
      [7, 9, 31, 33].each do |bad_len|
        root_key = V1::P256::PrivateKey.generate
        root = build_ca_certificate(common_name: "Bad NC Root #{bad_len}", issuer_name: "Bad NC Root #{bad_len}",
          subject_key: root_key, issuer_key: root_key,
          name_constraints_value: build_ip_nc.call(Bytes.new(bad_len, 0xFF_u8)), is_self_signed: true)
        leaf = build_leaf_certificate(issuer_name: "Bad NC Root #{bad_len}", issuer_key: root_key)
        expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /an iPAddress constraint of #{bad_len} bytes/) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost"))
        end
      end

      # Non-contiguous IPv4 mask (255.0.255.0) -> NoTrustedPath naming non-contiguous mask.
      non_contiguous = Bytes[127, 0, 0, 0, 255, 0, 255, 0]
      root_key = V1::P256::PrivateKey.generate
      root = build_ca_certificate(common_name: "Bad Mask Root", issuer_name: "Bad Mask Root",
        subject_key: root_key, issuer_key: root_key,
        name_constraints_value: build_ip_nc.call(non_contiguous), is_self_signed: true)
      leaf = build_leaf_certificate(issuer_name: "Bad Mask Root", issuer_key: root_key)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /an iPAddress constraint whose mask is not contiguous/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost"))
      end
    end
  end
end
