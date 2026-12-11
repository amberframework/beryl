require "../spec_helper"

private def read_with(bytes : Bytes, &)
  reader = Beryl::Encoding::DER::Reader.new(bytes)
  yield reader
  reader.finish
end

describe Beryl::Encoding::DER do
  it "reads a sequence of an integer, a boolean and an object identifier" do
    bytes = DerWriter.sequence(DerWriter.small_integer(5), Bytes[0x01, 0x01, 0xff], DerWriter.object_identifier("1.2.840.113549.1.1.11"))
    read_with(bytes) do |reader|
      reader.read_sequence do |sequence|
        sequence.read_small_integer.should eq(5)
        sequence.read_boolean.should be_true
        sequence.read_object_identifier.to_s.should eq("1.2.840.113549.1.1.11")
      end
    end
  end

  {
    "an indefinite length"                   => Bytes[0x30, 0x80, 0x00, 0x00],
    "a long-form length under 128"           => Bytes[0x04, 0x81, 0x01, 0x00],
    "a length with a leading zero"           => Bytes[0x04, 0x82, 0x00, 0x81] + Bytes.new(0x81),
    "a length past the input"                => Bytes[0x04, 0x05, 0x00],
    "a non-minimal integer"                  => Bytes[0x02, 0x02, 0x00, 0x01],
    "a BOOLEAN that is neither 0 nor FF"     => Bytes[0x01, 0x01, 0x01],
    "a BIT STRING with unused bits set"      => Bytes[0x03, 0x02, 0x01, 0x01],
    "an OID arc with a leading zero group"   => Bytes[0x06, 0x02, 0x80, 0x01],
    "a tag number below 31 in the long form" => Bytes[0x1f, 0x05, 0x00],
  }.each do |description, bytes|
    it "refuses #{description}" do
      expect_raises(Beryl::Encoding::MalformedEncoding) do
        read_with(bytes) do |reader|
          element = reader.read_element
          case element.tag
          when Beryl::Encoding::DER::INTEGER           then Beryl::Encoding::DER.check_minimal_integer(element)
          when Beryl::Encoding::DER::BOOLEAN           then Beryl::Encoding::DER::Reader.new(element.encoded).read_boolean
          when Beryl::Encoding::DER::BIT_STRING        then Beryl::Encoding::DER.decode_bit_string(element)
          when Beryl::Encoding::DER::OBJECT_IDENTIFIER then Beryl::Encoding::DER.check_object_identifier(element)
          end
        end
      end
    end
  end

  it "refuses nesting deeper than its limit" do
    bytes = Bytes[0x04, 0x00]
    40.times { bytes = DerWriter.sequence(bytes) }
    expect_raises(Beryl::Encoding::LimitExceeded) do
      reader = Beryl::Encoding::DER::Reader.new(bytes)
      descend = uninitialized Proc(Beryl::Encoding::DER::Reader, Nil)
      descend = ->(current : Beryl::Encoding::DER::Reader) do
        if current.next_is?(Beryl::Encoding::DER::SEQUENCE)
          current.read_sequence { |inner| descend.call(inner) }
        else
          current.read_element
        end
        nil
      end
      descend.call(reader)
    end
  end

  it "refuses an input larger than its limit" do
    expect_raises(Beryl::Encoding::LimitExceeded) do
      Beryl::Encoding::DER::Reader.new(Bytes.new(100), Beryl::Encoding::DER::Limits.new(largest_input_bytesize: 99))
    end
  end

  it "reads both time forms and refuses others" do
    utc = Bytes[0x17, 13] + "491231235959Z".to_slice
    generalized = Bytes[0x18, 15] + "20500101000000Z".to_slice
    Beryl::Encoding::DER::Reader.new(utc).read_time.should eq(Time.utc(2049, 12, 31, 23, 59, 59))
    Beryl::Encoding::DER::Reader.new(generalized).read_time.should eq(Time.utc(2050, 1, 1))
    expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::DER::Reader.new(Bytes[0x17, 11] + "4912312359Z".to_slice).read_time }
    expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::DER::Reader.new(Bytes[0x18, 15] + "20500230000000Z".to_slice).read_time }
  end
end

describe Beryl::Encoding::PEM do
  it "reads blocks and ignores text around them" do
    text = "comment\n" + Beryl::Encoding::PEM.encode(Bytes[1, 2, 3], label: "CERTIFICATE") + "more\r\n" +
           Beryl::Encoding::PEM.encode(Bytes[4], label: "X509 CRL")
    Beryl::Encoding::PEM.decode(text, label: "CERTIFICATE").should eq([Bytes[1, 2, 3]])
    Beryl::Encoding::PEM.decode_blocks(text).map(&.label).should eq(["CERTIFICATE", "X509 CRL"])
  end

  it "refuses a block whose END label differs, or that never ends" do
    expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::PEM.decode_blocks("-----BEGIN A-----\nAQID\n-----END B-----\n") }
    expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::PEM.decode_blocks("-----BEGIN A-----\nAQID\n") }
    expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::PEM.decode_blocks("-----BEGIN A-----\nAQ*D\n-----END A-----\n") }
  end
end

describe Beryl::Certificates::ServiceIdentity do
  it "matches DNS names as RFC 9525 §6.3 says" do
    {
      {"example.com", "example.com"}                 => true,
      {"EXAMPLE.com", "example.com."}                => true,
      {"*.example.com", "foo.example.com"}           => true,
      {"*.example.com", "a.b.example.com"}           => false,
      {"*.example.com", "example.com"}               => false,
      {"f*.example.com", "foo.example.com"}          => false,
      {"foo.*.example.com", "foo.bar.example.com"}   => false,
      {"*.com", "example.com"}                       => false,
      {"*.co.uk", "example.co.uk"}                   => false,
      {"*.s3.amazonaws.com", "x.s3.amazonaws.com"}   => true,
      {"foo_bar.example.com", "foo_bar.example.com"} => false,
    }.each do |(presented, reference), expected|
      identity = Beryl::Certificates::ServiceIdentity.new(reference)
      Beryl::Certificates::ServiceIdentity.domain_name_matches?(presented, identity.domain_name.not_nil!).should eq(expected)
    end
  end

  it "reads IP addresses and writes them in canonical form" do
    Beryl::Certificates::ServiceIdentity.new("192.0.2.1").ip_address.should eq(Bytes[192, 0, 2, 1])
    Beryl::Certificates::ServiceIdentity.parse_ip_address("192.168.001.001").should be_nil
    address = Beryl::Certificates::ServiceIdentity.parse_ip_address("2001:DB8:0:0:1:0:0:1").not_nil!
    Beryl::Certificates::ServiceIdentity.format_ip_address(address).should eq("2001:db8::1:0:0:1")
    Beryl::Certificates::ServiceIdentity.format_ip_address(Beryl::Certificates::ServiceIdentity.parse_ip_address("::ffff:192.0.2.1").not_nil!).should eq("::ffff:c000:201")
  end

  it "refuses a reference that is neither a name nor an address" do
    expect_raises(ArgumentError) { Beryl::Certificates::ServiceIdentity.new("bad name") }
    expect_raises(ArgumentError) { Beryl::Certificates::ServiceIdentity.new("ünicode.example") }
  end
end

describe Beryl::Certificates::PrivateKeyFile do
  it "reads a P-256 key from SEC 1 and from PKCS #8" do
    key = Beryl::Crypto::V1::P256::PrivateKey.generate
    scalar = key.to_slice
    sec1 = DerWriter.sequence(DerWriter.small_integer(1), DerWriter.octet_string(scalar),
      DerWriter.context(0, DerWriter.object_identifier("1.2.840.10045.3.1.7")))
    read = Beryl::Certificates::PrivateKeyFile.read_pem(Beryl::Encoding::PEM.encode(sec1, label: "EC PRIVATE KEY"))
    read.should be_a(Beryl::Crypto::V1::P256::PrivateKey)
    read.as(Beryl::Crypto::V1::P256::PrivateKey).public_key.should eq(key.public_key)

    inner = DerWriter.sequence(DerWriter.small_integer(1), DerWriter.octet_string(scalar))
    pkcs8 = DerWriter.sequence(DerWriter.small_integer(0),
      DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.2.1"), DerWriter.object_identifier("1.2.840.10045.3.1.7")),
      DerWriter.octet_string(inner))
    Beryl::Certificates::PrivateKeyFile.read_der(pkcs8).as(Beryl::Crypto::V1::P256::PrivateKey).public_key.should eq(key.public_key)
  end

  it "reads an Ed25519 key from PKCS #8 (RFC 8410 §7)" do
    seed = Random::Secure.random_bytes(32)
    pkcs8 = DerWriter.sequence(DerWriter.small_integer(0), DerWriter.sequence(DerWriter.object_identifier("1.3.101.112")),
      DerWriter.octet_string(DerWriter.octet_string(seed)))
    key = Beryl::Certificates::PrivateKeyFile.read_pem(Beryl::Encoding::PEM.encode(pkcs8, label: "PRIVATE KEY"))
    key.as(Beryl::Crypto::V1::Ed25519::SigningKey).verification_key.to_slice.should eq(Beryl::Crypto::V1::Ed25519::SigningKey.new(seed).verification_key.to_slice)
  end

  it "reads an RSA key from PKCS #1" do
    test_file = Wycheproof::TestFile(Wycheproof::RsaSignatureTestGroup).from_json(VectorFile.read("wycheproof/rsa_pkcs1_2048_sig_gen_test.json"))
    components = RsaKeyComponents.from_wycheproof(test_file.list_of_test_groups.first.private_key)
    der = DerWriter.sequence(DerWriter.small_integer(0), DerWriter.integer(components.modulus), DerWriter.integer(components.public_exponent),
      DerWriter.integer(components.private_exponent), DerWriter.integer(components.first_prime), DerWriter.integer(components.second_prime),
      DerWriter.integer(components.first_prime_exponent), DerWriter.integer(components.second_prime_exponent), DerWriter.integer(components.coefficient))
    key = Beryl::Certificates::PrivateKeyFile.read_pem(Beryl::Encoding::PEM.encode(der, label: "RSA PRIVATE KEY"))
    key.as(Beryl::Crypto::V1::RSA::PrivateKey).modulus_bit_count.should eq(2048)
  end

  it "refuses a key on a curve Beryl does not sign with" do
    sec1 = DerWriter.sequence(DerWriter.small_integer(1), DerWriter.octet_string(Bytes.new(48, 1_u8)),
      DerWriter.context(0, DerWriter.object_identifier("1.3.132.0.34")))
    expect_raises(Beryl::Certificates::UnsupportedKey) { Beryl::Certificates::PrivateKeyFile.read_elliptic_curve_der(sec1) }
  end
end

describe Beryl::Certificates do
  it "verifies a real chain against the Mozilla roots" do
    suite = X509Limbo::Suite.from_json(VectorFile.read("x509-limbo/limbo.json"))
    testcase = suite.testcases.find { |candidate| candidate.id == "online::google.com" }.not_nil!
    chain = Beryl::Certificates.read_pem_chain(testcase.peer_certificate + testcase.untrusted_intermediates.join)
    time = Time.parse_rfc3339(testcase.validation_time.not_nil!)
    path = Beryl::Certificates::ChainVerification.new(Beryl::Certificates::TrustStore.mozilla, limits: Beryl::Certificates::ChainVerification::Limits.new(largest_elapsed_time: 5.seconds))
      .verify(chain.first, chain[1..], identity: Beryl::Certificates::ServiceIdentity.new("google.com"), time: time)
    Beryl::Certificates::TrustStore.mozilla.includes?(path.last).should be_true
  end

  # Found by the DER fuzzer (CI run 47295558693): a five-byte version
  # INTEGER raised OverflowError instead of MalformedCertificate.
  {
    "v1 written out"                 => {DerWriter.small_integer(0), "an explicit version 1"},
    "a version past v3"              => {DerWriter.small_integer(3), "a certificate version other than v1, v2 or v3"},
    "a negative version"             => {DerWriter.element(0x02_u8, Bytes[0xff]), "a certificate version other than v1, v2 or v3"},
    "a version over 32 bits"         => {DerWriter.integer(Bytes[0x02, 0x02, 0x11, 0x00, 0x93]), "a certificate version other than v1, v2 or v3"},
    "a version of 64 bits"           => {DerWriter.integer(Bytes[0x7f, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]), "a certificate version other than v1, v2 or v3"},
    "v3 not in its shortest form"    => {DerWriter.element(0x02_u8, Bytes[0x00, 0x02]), "the INTEGER is not in its shortest form"},
    "an INTEGER longer than 8 bytes" => {DerWriter.element(0x02_u8, Bytes[0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02]), "the INTEGER does not fit in 64 bits"},
  }.each do |description, (version_integer, reason)|
    it "refuses a certificate whose explicit version is #{description}" do
      encoded = DerWriter.sequence(DerWriter.sequence(DerWriter.context(0, version_integer)))
      expect_raises(Beryl::Certificates::MalformedCertificate, reason) do
        Beryl::Certificates::Certificate.new(encoded)
      end
    end
  end
end

private def read_name(attribute_value : Bytes) : Beryl::Certificates::DistinguishedName
  name = DerWriter.sequence(DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier("2.5.4.3"), attribute_value)))
  reader = Beryl::Encoding::DER::Reader.new(name)
  Beryl::Certificates::DistinguishedName.read(reader)
end

describe Beryl::Certificates::DistinguishedName do
  it "reads the string types names use" do
    read_name(DerWriter.element(0x0c_u8, "café".to_slice)).list_of_common_names.first.should eq("café".to_slice)
    read_name(DerWriter.element(0x13_u8, "Example, Inc.".to_slice)).list_of_common_names.size.should eq(1)
    read_name(DerWriter.element(0x1e_u8, Bytes[0x00, 0x41])).list_of_common_names.size.should eq(1)
  end

  # Values the mutation differential found OpenSSL 4.1.0 refusing.
  {
    "a UTF8String that is not UTF-8"         => DerWriter.element(0x0c_u8, Bytes[0xc3, 0x28]),
    "a PrintableString with an @"            => DerWriter.element(0x13_u8, "a@b".to_slice),
    "an IA5String with a byte outside ASCII" => DerWriter.element(0x16_u8, Bytes[0x41, 0xe9]),
    "a BMPString of odd length"              => DerWriter.element(0x1e_u8, Bytes[0x00, 0x41, 0x00]),
    "a BMPString holding a surrogate"        => DerWriter.element(0x1e_u8, Bytes[0xd8, 0x00]),
    "a UniversalString past U+10FFFF"        => DerWriter.element(0x1c_u8, Bytes[0x41, 0x42, 0x43, 0x44]),
    "an INTEGER value"                       => DerWriter.small_integer(1),
    "a GraphicString value"                  => DerWriter.element(0x19_u8, "a".to_slice),
    "a context-specific value"               => DerWriter.element(0x80_u8, "a".to_slice),
  }.each do |description, value|
    it "refuses #{description}" do
      expect_raises(Beryl::Encoding::MalformedEncoding) { read_name(value) }
    end
  end
end

describe "Beryl::Encoding::DER::Reader#check_universal_contents" do
  it "accepts well-formed values of any class and refuses malformed universal ones" do
    good = DerWriter.sequence(Bytes[0x01, 0x01, 0xff], Bytes[0x05, 0x00], DerWriter.element(0x80_u8, Bytes[0x01, 0x01, 0x05]))
    read_with(good) { |reader| reader.check_universal_contents(reader.read_element) }
    {Bytes[0x01, 0x02, 0x00, 0x00], Bytes[0x05, 0x01, 0x00], Bytes[0x24, 0x00], Bytes[0x17, 0x01, 0x30]}.each do |bad|
      expect_raises(Beryl::Encoding::MalformedEncoding) do
        read_with(DerWriter.sequence(bad)) { |reader| reader.check_universal_contents(reader.read_element) }
      end
    end
  end
end

describe Beryl::Certificates::ExtensionDecoding do
  it "refuses a key usage with no bit set (RFC 5280 §4.2.1.3)" do
    expect_raises(Beryl::Encoding::MalformedEncoding) do
      read_with(Bytes[0x03, 0x01, 0x00]) { |reader| Beryl::Certificates::ExtensionDecoding.key_usage(reader) }
    end
  end

  it "reads CRL distribution points and refuses a malformed full name" do
    uri = DerWriter.element(0x86_u8, "http://crl.example/ca.crl".to_slice)
    good = DerWriter.sequence(DerWriter.sequence(DerWriter.context(0, DerWriter.context(0, uri))))
    read_with(good) { |reader| Beryl::Certificates::ExtensionDecoding.distribution_points(reader).should eq(1) }

    # An ediPartyName whose contents are not EDIPartyName.
    edi = DerWriter.element(0xa5_u8, "http://crl.example/ca.crl".to_slice)
    bad = DerWriter.sequence(DerWriter.sequence(DerWriter.context(0, DerWriter.context(0, edi))))
    expect_raises(Beryl::Encoding::MalformedEncoding) do
      read_with(bad) { |reader| Beryl::Certificates::ExtensionDecoding.distribution_points(reader) }
    end
  end
end

private def build_profile_certificate(
  *,
  issuer_name : String,
  subject_name : String,
  subject_public_key_info : Bytes,
  signer : Beryl::Crypto::V1::P256::PrivateKey,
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

private def build_key_usage_leaf(
  issuer_name : String,
  issuer_key : Beryl::Crypto::V1::P256::PrivateKey,
  key_usage_bytes : Bytes,
) : Beryl::Certificates::Certificate
  leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
  ski = TestCertificateAuthority.key_identifier(spki)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, key_usage_bytes)),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki))),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(ski)),
    TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
    TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))),
  ]
  der = build_profile_certificate(
    issuer_name: issuer_name,
    subject_name: "localhost",
    subject_public_key_info: spki,
    signer: issuer_key,
    extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, DerWriter.concat(extensions))),
  )
  Beryl::Certificates::Certificate.new(der)
end

describe "Beryl::Certificates RFC 5280 certificate encoding limits (CERT-15, CERT-18, CERT-19, CERT-21)" do
  describe "Certificate version parsing and profile check (RFC 5280 §4.1.2.1, CERT-15)" do
    it "parses implicit v1, explicit v2 and v3, refuses explicit v1 and v4+, and refuses v2 in path validation" do
      authority = TestCertificateAuthority::Authority.new("Version Test Root")
      leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
      spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)

      v1_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v1.example",
        subject_public_key_info: spki, signer: authority.private_key, version_element: nil,
      )
      Beryl::Certificates::Certificate.new(v1_der).version.should eq(1)

      v2_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v2.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
      )
      v2_cert = Beryl::Certificates::Certificate.new(v2_der)
      v2_cert.version.should eq(2)

      v3_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v3.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(2)),
      )
      Beryl::Certificates::Certificate.new(v3_der).version.should eq(3)

      explicit_v1 = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "bad.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(0)),
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /an explicit version 1/) do
        Beryl::Certificates::Certificate.new(explicit_v1)
      end

      explicit_v4 = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "bad.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(3)),
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /a certificate version other than v1, v2 or v3/) do
        Beryl::Certificates::Certificate.new(explicit_v4)
      end

      error = expect_raises(Beryl::Certificates::VerificationFailed, /version 2; certificates must be version 3/) do
        Beryl::Certificates::ChainVerification.new(authority.trust_store).verify(v2_cert)
      end
      error.reason.should eq(Beryl::Certificates::FailureReason::LeafProfileViolation)
    end
  end

  describe "Certificate extensions uniqueness, non-empty list, and version gating (RFC 5280 §4.1, §4.1.2.8-9, §4.2, CERT-18, CERT-19)" do
    it "parses 1 extension on v3 and unique identifier on v2, and refuses duplicate extensions, empty extensions, v2 extensions, and v1 unique identifier" do
      authority = TestCertificateAuthority::Authority.new("Extensions Test Root")
      leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
      spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
      key_usage = TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80]))

      # Smallest valid: v3 with 1 extension.
      one_ext_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "ok.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
      )
      Beryl::Certificates::Certificate.new(one_ext_der).list_of_extensions.size.should eq(1)

      # Duplicate keyUsage (2.5.29.15) -> MalformedCertificate.
      dup_ext_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "dup.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage, key_usage)),
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /the extension 2\.5\.29\.15 appears twice \(RFC 5280 §4\.2\)/) do
        Beryl::Certificates::Certificate.new(dup_ext_der)
      end

      # Empty [3] extensions list -> MalformedCertificate.
      empty_ext_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "empty.example",
        subject_public_key_info: spki, signer: authority.private_key,
        extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, Bytes.empty)),
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /an empty extensions list/) do
        Beryl::Certificates::Certificate.new(empty_ext_der)
      end

      # Extensions on a v2 certificate -> MalformedCertificate.
      v2_with_ext_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v2ext.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
        extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /extensions in a certificate older than version 3/) do
        Beryl::Certificates::Certificate.new(v2_with_ext_der)
      end

      # Unique identifier on v2 parses; unique identifier on v1 is refused.
      uid = DerWriter.element(0x81_u8, Bytes[0, 0xAA])
      v2_uid_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v2uid.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: DerWriter.context(0, DerWriter.small_integer(1)),
        issuer_unique_id: uid,
      )
      Beryl::Certificates::Certificate.new(v2_uid_der).version.should eq(2)

      v1_uid_der = build_profile_certificate(
        issuer_name: authority.common_name, subject_name: "v1uid.example",
        subject_public_key_info: spki, signer: authority.private_key,
        version_element: nil,
        issuer_unique_id: uid,
      )
      expect_raises(Beryl::Certificates::MalformedCertificate, /a unique identifier in a version 1 certificate/) do
        Beryl::Certificates::Certificate.new(v1_uid_der)
      end
    end
  end

  describe "keyUsage BIT STRING bit-count limits (RFC 5280 §4.2.1.3, CERT-21)" do
    it "accepts 1, 9, and 16 bits and refuses 0 bits set and 17 bits" do
      authority = TestCertificateAuthority::Authority.new("KeyUsage Test Root")

      # 1 bit (digitalSignature).
      one_bit = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80])
      one_bit.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature)

      # 9 bits (digitalSignature + decipherOnly: unused=7 on byte 2, bit 8 = 0x80).
      nine_bits = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80, 0x80])
      nine_bits.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature | Beryl::Certificates::KeyUsage::DecipherOnly)

      # 16 bits (2 content bytes, 0 unused bits; bits 9..15 ignored).
      sixteen_bits = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[0, 0x80, 0x00])
      sixteen_bits.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature)

      # 17 bits (3 content bytes, 7 unused bits) -> refused.
      expect_raises(Beryl::Certificates::MalformedCertificate, /a key usage with more than 9 bits/) do
        build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80, 0x00, 0x00])
      end

      # 0 bits set -> refused.
      expect_raises(Beryl::Certificates::MalformedCertificate, /a key usage with no bit set \(RFC 5280 §4\.2\.1\.3\)/) do
        build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x00])
      end
    end
  end
end
