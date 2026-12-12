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
    descend = uninitialized Proc(Beryl::Encoding::DER::Reader, Int32)
    descend = ->(current : Beryl::Encoding::DER::Reader) : Int32 do
      if current.next_is?(Beryl::Encoding::DER::SEQUENCE)
        current.read_sequence { |inner| descend.call(inner) }
      else
        current.read_element
        current.depth
      end
    end

    # Smallest valid: 0 nesting levels (a bare primitive element).
    bare = Bytes[0x04, 0x00]
    descend.call(Beryl::Encoding::DER::Reader.new(bare)).should eq(0)

    # Largest valid: 32 nested SEQUENCEs (default largest_nesting_depth = 32).
    at_limit = bare
    32.times { at_limit = DerWriter.sequence(at_limit) }
    descend.call(Beryl::Encoding::DER::Reader.new(at_limit)).should eq(32)

    # One step above: 33 nested SEQUENCEs raises LimitExceeded with exact message.
    one_too_deep = DerWriter.sequence(at_limit)
    expect_raises(Beryl::Encoding::LimitExceeded, /\Aelements nest deeper than 32 levels\z/) do
      descend.call(Beryl::Encoding::DER::Reader.new(one_too_deep))
    end
  end

  it "refuses an input larger than its limit" do
    Beryl::Encoding::DER::Limits.new.largest_input_bytesize.should eq(65_536)

    # Smallest valid DER element (2-byte NULL) reads; empty input fails on read_element.
    Beryl::Encoding::DER::Reader.new(Bytes[0x05, 0x00]).read_element.tag.should eq(Beryl::Encoding::DER::NULL)
    expect_raises(Beryl::Encoding::MalformedEncoding, /\Aan element was expected, the input ended \(at byte 0\)\z/) do
      Beryl::Encoding::DER::Reader.new(Bytes.empty).read_element
    end

    # Largest valid under the default limit: 65,536 bytes (4-byte OCTET STRING header + 65,532 content bytes).
    at_default_limit = DerWriter.octet_string(Bytes.new(65_532))
    at_default_limit.size.should eq(65_536)
    reader = Beryl::Encoding::DER::Reader.new(at_default_limit)
    reader.read_element(Beryl::Encoding::DER::OCTET_STRING).content.size.should eq(65_532)
    reader.finish

    # One step above default limit: 65,537 bytes raises LimitExceeded with exact message.
    expect_raises(Beryl::Encoding::LimitExceeded, /\Athe input has 65537 bytes; the limit is 65536\z/) do
      Beryl::Encoding::DER::Reader.new(Bytes.new(65_537))
    end

    # Custom limit: 99 accepted, 100 refused.
    custom_limits = Beryl::Encoding::DER::Limits.new(largest_input_bytesize: 99)
    Beryl::Encoding::DER::Reader.new(DerWriter.octet_string(Bytes.new(97)), custom_limits).read_element.content.size.should eq(97)
    expect_raises(Beryl::Encoding::LimitExceeded, /\Athe input has 100 bytes; the limit is 99\z/) do
      Beryl::Encoding::DER::Reader.new(Bytes.new(100), custom_limits)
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
private def build_sec1_ec_private_key(version : Int32, private_key : Beryl::Crypto::V1::P256::PrivateKey) : Bytes
  DerWriter.sequence(
    DerWriter.small_integer(version),
    DerWriter.octet_string(private_key.to_slice),
    DerWriter.context(0, DerWriter.object_identifier("1.2.840.10045.3.1.7")),
  )
end

# Builds a DER-encoded PKCS #1 RSAPrivateKey from a 2048-bit Wycheproof key
# with the given *version_bytes*.
private def build_pkcs1_rsa_private_key(version_bytes : Bytes) : Bytes
  test_file = Wycheproof::TestFile(Wycheproof::RsaSignatureTestGroup).from_json(
    VectorFile.read("wycheproof/rsa_pkcs1_2048_sig_gen_test.json")
  )
  components = RsaKeyComponents.from_wycheproof(test_file.list_of_test_groups.first.private_key)
  DerWriter.sequence(
    DerWriter.element(0x02_u8, version_bytes),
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

describe "Beryl::Certificates ServiceIdentity and PrivateKeyFile limits" do
  describe "ServiceIdentity DNS name length limits (RFC 1035 §2.3.4, RFC 9525 §6.1, CERT-34)" do
    it "accepts 1-byte and 253-byte names and refuses empty and 254-byte names" do
      Beryl::Certificates::ServiceIdentity.new("a").domain_name.should eq("a")

      # 63 + 1 + 63 + 1 + 63 + 1 + 61 = 253 bytes.
      longest_valid = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 61)
      longest_valid.bytesize.should eq(253)
      Beryl::Certificates::ServiceIdentity.new(longest_valid).domain_name.should eq(longest_valid)
      Beryl::Certificates::ServiceIdentity.new(longest_valid + ".").domain_name.should eq(longest_valid)

      # One step below: empty string.
      expect_raises(ArgumentError, /\A"" is neither an IP address nor a DNS name in A-label form\z/) do
        Beryl::Certificates::ServiceIdentity.new("")
      end

      # One step above: 254 bytes.
      too_long = ("a" * 63) + "." + ("b" * 63) + "." + ("c" * 63) + "." + ("d" * 62)
      too_long.bytesize.should eq(254)
      expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
        Beryl::Certificates::ServiceIdentity.new(too_long)
      end

      Beryl::Certificates::ServiceIdentity.domain_name_matches?(longest_valid, longest_valid).should be_true
      Beryl::Certificates::ServiceIdentity.domain_name_matches?(too_long, too_long).should be_false
    end
  end

  describe "ServiceIdentity DNS label length and hyphen limits (RFC 1035 §2.3.4, RFC 9525 §6.1, CERT-35)" do
    it "accepts 1-byte and 63-byte labels and refuses 64-byte, empty, leading-hyphen, and trailing-hyphen labels" do
      Beryl::Certificates::ServiceIdentity.new("a.example").domain_name.should eq("a.example")

      max_label = ("a" * 63) + ".example"
      Beryl::Certificates::ServiceIdentity.new(max_label).domain_name.should eq(max_label)

      too_long_label = ("a" * 64) + ".example"
      [too_long_label, "a..b", "-a.example", "a-.example"].each do |invalid|
        expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
          Beryl::Certificates::ServiceIdentity.new(invalid)
        end
      end
    end
  end

  describe "ServiceIdentity IPv4 octet range limits (RFC 9525 §6.4, CERT-36)" do
    it "accepts 0.0.0.0 and 255.255.255.255 and refuses -1, 256, empty octets, wrong part counts, 4-digit octets, and leading zeros" do
      Beryl::Certificates::ServiceIdentity.parse_ip_address("0.0.0.0").should eq(Bytes[0, 0, 0, 0])
      Beryl::Certificates::ServiceIdentity.parse_ip_address("255.255.255.255").should eq(Bytes[255, 255, 255, 255])

      ["-1.0.0.0", "1..2.3", "256.0.0.1", "1.2.3", "1.2.3.4.5", "1234.0.0.1", "01.2.3.4"].each do |invalid|
        Beryl::Certificates::ServiceIdentity.parse_ip_address(invalid).should be_nil
        expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
          Beryl::Certificates::ServiceIdentity.new(invalid)
        end
      end
    end
  end

  describe "ServiceIdentity IPv6 text length and hex-group limits (RFC 4291 §2.2, CERT-37)" do
    it "accepts :: (2 chars) and the 45-char embedded-IPv4 form, and refuses 1-char, empty-group, 46-char, 5-hex-digit, and double :: forms" do
      Beryl::Certificates::ServiceIdentity.parse_ip_address("::").should eq(Bytes.new(16, 0_u8))

      longest_ipv6 = "0000:0000:0000:0000:0000:ffff:255.255.255.255"
      longest_ipv6.size.should eq(45)
      parsed = Beryl::Certificates::ServiceIdentity.parse_ip_address(longest_ipv6)
      parsed.should eq(Bytes[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xFF, 0xFF, 255, 255, 255, 255])

      # One step below 2 chars (1 char), empty hex groups without "::",
      # one step above 45 chars (46 chars), 5-hex-digit group, and two "::" runs.
      too_long = "00000:0000:0000:0000:0000:ffff:255.255.255.255"
      too_long.size.should eq(46)
      [":", ":1", "1:2:3:4:5:6:7:", too_long, "00001::1", "1::2::3"].each do |invalid|
        Beryl::Certificates::ServiceIdentity.parse_ip_address(invalid).should be_nil
        expect_raises(ArgumentError, /is neither an IP address nor a DNS name in A-label form\z/) do
          Beryl::Certificates::ServiceIdentity.new(invalid)
        end
      end
    end
  end

  describe "PrivateKeyFile PKCS #8 version limits (RFC 5208 §5, RFC 5958 §2, CERT-38)" do
    it "accepts version 0 and version 1 (with public key [1]) and refuses version -1 and version 2" do
      seed = Bytes.new(32) { |i| (i + 1).to_u8 }
      expected = Beryl::Crypto::V1::Ed25519::SigningKey.new(seed)

      key_v0 = Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[0], seed: seed))
      if key_v0.is_a?(Beryl::Crypto::V1::Ed25519::SigningKey)
        key_v0.verification_key.to_slice.should eq(expected.verification_key.to_slice)
      else
        fail "expected Ed25519::SigningKey, got #{key_v0.class}"
      end

      key_v1 = Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(
        version_bytes: Bytes[1], seed: seed, trailing_public_key: expected.verification_key.to_slice))
      if key_v1.is_a?(Beryl::Crypto::V1::Ed25519::SigningKey)
        key_v1.verification_key.to_slice.should eq(expected.verification_key.to_slice)
      else
        fail "expected Ed25519::SigningKey, got #{key_v1.class}"
      end

      # One step below: -1 (two's complement 0xFF).
      expect_raises(Beryl::Certificates::UnsupportedKey, /\APKCS #8 version -1\z/) do
        Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[0xFF], seed: seed))
      end

      # One step above: 2.
      expect_raises(Beryl::Certificates::UnsupportedKey, /\APKCS #8 version 2\z/) do
        Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(version_bytes: Bytes[2], seed: seed))
      end
    end
  end

  describe "PrivateKeyFile SEC 1 ECPrivateKey version limits (RFC 5915 §3, CERT-39)" do
    it "accepts version 1 and refuses version 0 and version 2" do
      private_key = Beryl::Crypto::V1::P256::PrivateKey.generate

      parsed = Beryl::Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(1, private_key))
      if parsed.is_a?(Beryl::Crypto::V1::P256::PrivateKey)
        parsed.public_key.to_uncompressed.should eq(private_key.public_key.to_uncompressed)
      else
        fail "expected P256::PrivateKey, got #{parsed.class}"
      end

      expect_raises(Beryl::Certificates::UnsupportedKey, /\AECPrivateKey version 0\z/) do
        Beryl::Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(0, private_key))
      end
      expect_raises(Beryl::Certificates::UnsupportedKey, /\AECPrivateKey version 2\z/) do
        Beryl::Certificates::PrivateKeyFile.read_elliptic_curve_der(build_sec1_ec_private_key(2, private_key))
      end
    end
  end

  describe "PrivateKeyFile Ed25519 seed length and parameters limits (RFC 8410 §7, CERT-40)" do
    it "accepts a 32-byte seed without parameters and refuses 31-byte, 33-byte, and parameterized keys" do
      valid = Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(32, 0x33_u8)))
      valid.should be_a(Beryl::Crypto::V1::Ed25519::SigningKey)

      expect_raises(Beryl::Certificates::UnsupportedKey, /\Aan Ed25519 key of 31 bytes\z/) do
        Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(31, 0x33_u8)))
      end
      expect_raises(Beryl::Certificates::UnsupportedKey, /\Aan Ed25519 key of 33 bytes\z/) do
        Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(seed: Bytes.new(33, 0x33_u8)))
      end
      expect_raises(Beryl::Certificates::UnsupportedKey, /\Aan Ed25519 key with algorithm parameters\z/) do
        Beryl::Certificates::PrivateKeyFile.read_der(build_ed25519_pkcs8(
          seed: Bytes.new(32, 0x33_u8), algorithm_parameters: Bytes[0x05, 0x00]))
      end
    end
  end

  describe "PrivateKeyFile RSA PKCS #1 version and trailing-byte limits (RFC 8017 Appendix A.1.2, CERT-41)" do
    it "accepts version 0, refuses version -1 and version 1 (UnsupportedKey), and refuses trailing bytes (MalformedCertificate)" do
      valid_der = build_pkcs1_rsa_private_key(Bytes[0])
      Beryl::Certificates::PrivateKeyFile.read_rsa_der(valid_der).should be_a(Beryl::Crypto::V1::RSA::PrivateKey)

      # One step below: -1 (two's complement 0xFF).
      expect_raises(Beryl::Certificates::UnsupportedKey, /\Aan RSA key with more than two primes\z/) do
        Beryl::Certificates::PrivateKeyFile.read_rsa_der(build_pkcs1_rsa_private_key(Bytes[0xFF]))
      end

      # One step above: 1.
      expect_raises(Beryl::Certificates::UnsupportedKey, /\Aan RSA key with more than two primes\z/) do
        Beryl::Certificates::PrivateKeyFile.read_rsa_der(build_pkcs1_rsa_private_key(Bytes[1]))
      end

      expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe RSA key is malformed: 1 bytes follow the last element \(at byte #{valid_der.size}\)\z/) do
        Beryl::Certificates::PrivateKeyFile.read_rsa_der(valid_der + Bytes[0x00])
      end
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

describe Beryl::Certificates::Certificate do
  describe ".new" do
    it "parses a valid v3 certificate with one extension under default limits" do
      authority = TestCertificateAuthority::Authority.new("Profile Golden Root")
      leaf = authority.issue.list_of_certificates.first
      parsed = Beryl::Certificates::Certificate.new(leaf.encoded)
      parsed.version.should eq(3)
    end

    context "at the boundary: certificate version parsing (RFC 5280 §4.1.2.1, CERT-15)" do
      it "parses implicit v1, explicit v2, and explicit v3" do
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
        Beryl::Certificates::Certificate.new(v2_der).version.should eq(2)

        v3_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "v3.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(2)),
        )
        Beryl::Certificates::Certificate.new(v3_der).version.should eq(3)
      end
    end

    context "just past the boundary: certificate version parsing and profile check (RFC 5280 §4.1.2.1, CERT-15)" do
      it "refuses explicit v1 and v4 at parse" do
        authority = TestCertificateAuthority::Authority.new("Version Test Root")
        leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)

        explicit_v1 = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "bad.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(0)),
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: an explicit version 1 \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(explicit_v1)
        end

        explicit_v4 = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "bad.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(3)),
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: a certificate version other than v1, v2 or v3 \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(explicit_v4)
        end
      end

      it "refuses a parsed v2 certificate during path verification" do
        authority = TestCertificateAuthority::Authority.new("Version Test Root")
        leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)

        v2_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "v2.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(1)),
        )
        v2_cert = Beryl::Certificates::Certificate.new(v2_der)

        error = expect_raises(Beryl::Certificates::VerificationFailed) do
          Beryl::Certificates::ChainVerification.new(authority.trust_store).verify(v2_cert)
        end
        error.reason.should eq(Beryl::Certificates::FailureReason::LeafProfileViolation)
        error.message.should eq("the leaf CN=v2.example: version 2; certificates must be version 3")
      end
    end

    context "at the boundary: certificate extensions and unique identifiers (RFC 5280 §4.1, §4.1.2.8-9, §4.2, CERT-18, CERT-19)" do
      it "parses v3 with 1 extension and v2 with an issuer unique identifier" do
        authority = TestCertificateAuthority::Authority.new("Extensions Test Root")
        leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
        key_usage = TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80]))

        one_ext_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "ok.example",
          subject_public_key_info: spki, signer: authority.private_key,
          extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
        )
        Beryl::Certificates::Certificate.new(one_ext_der).list_of_extensions.size.should eq(1)

        uid = DerWriter.element(0x81_u8, Bytes[0, 0xAA])
        v2_uid_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "v2uid.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(1)),
          issuer_unique_id: uid,
        )
        Beryl::Certificates::Certificate.new(v2_uid_der).version.should eq(2)
      end
    end

    context "just past the boundary: certificate extensions and unique identifiers (RFC 5280 §4.1, §4.1.2.8-9, §4.2, CERT-18, CERT-19)" do
      it "refuses duplicate extensions with MalformedCertificate (CERT-18)" do
        authority = TestCertificateAuthority::Authority.new("Extensions Test Root")
        leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
        key_usage = TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80]))

        dup_ext_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "dup.example",
          subject_public_key_info: spki, signer: authority.private_key,
          extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage, key_usage)),
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: the extension 2\.5\.29\.15 appears twice \(RFC 5280 §4\.2\) \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(dup_ext_der)
        end
      end

      it "refuses an empty extensions list, extensions on v2, and unique identifiers on v1 (CERT-19)" do
        authority = TestCertificateAuthority::Authority.new("Extensions Test Root")
        leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
        spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
        key_usage = TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80]))

        empty_ext_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "empty.example",
          subject_public_key_info: spki, signer: authority.private_key,
          extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, Bytes.empty)),
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: an empty extensions list \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(empty_ext_der)
        end

        v2_with_ext_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "v2ext.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: DerWriter.context(0, DerWriter.small_integer(1)),
          extensions_element: DerWriter.context(3, DerWriter.sequence(key_usage)),
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: extensions in a certificate older than version 3 \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(v2_with_ext_der)
        end

        uid = DerWriter.element(0x81_u8, Bytes[0, 0xAA])
        v1_uid_der = build_profile_certificate(
          issuer_name: authority.common_name, subject_name: "v1uid.example",
          subject_public_key_info: spki, signer: authority.private_key,
          version_element: nil,
          issuer_unique_id: uid,
        )
        expect_raises(Beryl::Certificates::MalformedCertificate, /\Athe certificate is malformed: a unique identifier in a version 1 certificate \(at byte \d+\)\z/) do
          Beryl::Certificates::Certificate.new(v1_uid_der)
        end
      end
    end

    context "at the boundary: keyUsage BIT STRING bit-count limits (RFC 5280 §4.2.1.3, CERT-21)" do
      it "accepts 1 bit, 9 bits, and 16 bits with an out-of-range set bit ignored" do
        authority = TestCertificateAuthority::Authority.new("KeyUsage Test Root")

        # 1 bit (digitalSignature).
        one_bit = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80])
        one_bit.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature)

        # 9 bits (digitalSignature + decipherOnly: unused=7 on byte 2, bit 8 = 0x80).
        nine_bits = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80, 0x80])
        nine_bits.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature | Beryl::Certificates::KeyUsage::DecipherOnly)

        # 16 bits (2 content bytes, 0 unused bits; bit 15 = 0x01 is set and ignored beyond bits 0..8).
        sixteen_bits = build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[0, 0x80, 0x01])
        sixteen_bits.key_usage.should eq(Beryl::Certificates::KeyUsage::DigitalSignature)
      end
    end

    context "just past the boundary: keyUsage BIT STRING bit-count limits (RFC 5280 §4.2.1.3, CERT-21)" do
      it "refuses a 0-length BIT STRING and a 1-clear-bit BIT STRING with exact MalformedCertificate messages" do
        authority = TestCertificateAuthority::Authority.new("KeyUsage Test Root")

        # 0 bits (empty BIT STRING: unused=0, 0 content bytes) -> refused with exact message.
        empty_error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[0])
        end
        empty_error.message.should eq("the certificate is malformed: a key usage with no bit set (RFC 5280 §4.2.1.3) (at byte 0)")

        # 1 bit whose value is 0 -> refused with exact message.
        clear_error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x00])
        end
        clear_error.message.should eq("the certificate is malformed: a key usage with no bit set (RFC 5280 §4.2.1.3) (at byte 0)")
      end

      it "refuses 17 bits with the exact MalformedCertificate message" do
        authority = TestCertificateAuthority::Authority.new("KeyUsage Test Root")

        # 17 bits (3 content bytes, 7 unused bits) -> refused with exact message.
        error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          build_key_usage_leaf(authority.common_name, authority.private_key, Bytes[7, 0x80, 0x00, 0x00])
        end
        error.message.should eq("the certificate is malformed: a key usage with more than 9 bits (at byte 0)")
      end
    end
  end
end

private def encode_der_time_element(tag_byte : UInt8, text : String) : Bytes
  bytes = text.to_slice
  encoded = Bytes.new(2 + bytes.size)
  encoded[0] = tag_byte
  encoded[1] = bytes.size.to_u8
  bytes.copy_to(encoded[2, bytes.size])
  encoded
end

describe Beryl::Encoding::DER::Reader do
  describe "#read_octet_string" do
    it "reads a short-form OCTET STRING" do
      Beryl::Encoding::DER::Reader.new(Bytes[0x04_u8, 0x03_u8, 0x01_u8, 0x02_u8, 0x03_u8]).read_octet_string.should eq(Bytes[0x01_u8, 0x02_u8, 0x03_u8])
    end

    context "at the boundary: DER length encoding (X.690 §8.1.3.5, §10.1, CERT-3, CERT-4)" do
      it "accepts 1-byte and 4-byte long-form lengths up to Int32::MAX (CERT-3)" do
        # Smallest valid long-form length: 1 length byte (0x81 0x80) with 128 content bytes.
        one_len_byte = Bytes.new(3 + 128, 0xaa_u8)
        one_len_byte[0] = 0x04_u8
        one_len_byte[1] = 0x81_u8
        one_len_byte[2] = 0x80_u8
        Beryl::Encoding::DER::Reader.new(one_len_byte).read_octet_string.size.should eq(128)

        # Largest valid length byte count: 4 length bytes (0x84 0x01 0x00 0x00 0x00) and
        # largest valid value Int32::MAX (0x84 0x7f 0xff 0xff 0xff). Both headers are accepted
        # and fail only on remaining input length.
        four_len_bytes = Bytes[0x04_u8, 0x84_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(four_len_bytes).read_octet_string
        end
        error.message.should eq("the length 16777216 runs past the 0 bytes left (at byte 0)")

        max_int32 = Bytes[0x04_u8, 0x84_u8, 0x7f_u8, 0xff_u8, 0xff_u8, 0xff_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(max_int32).read_octet_string
        end
        error.message.should eq("the length 2147483647 runs past the 0 bytes left (at byte 0)")
      end

      it "accepts short-form 0 and 127 and long-form 128 lengths (CERT-4)" do
        Beryl::Encoding::DER::Reader.new(Bytes[0x04_u8, 0x00_u8]).read_octet_string.should be_empty

        # Largest short-form length: 127 (0x7f).
        short_127 = Bytes.new(2 + 127, 0x11_u8)
        short_127[0] = 0x04_u8
        short_127[1] = 0x7f_u8
        Beryl::Encoding::DER::Reader.new(short_127).read_octet_string.size.should eq(127)

        # Smallest long-form length: 128 (0x81 0x80).
        long_128 = Bytes.new(3 + 128, 0x22_u8)
        long_128[0] = 0x04_u8
        long_128[1] = 0x81_u8
        long_128[2] = 0x80_u8
        Beryl::Encoding::DER::Reader.new(long_128).read_octet_string.size.should eq(128)
      end
    end

    context "just past the boundary: DER length encoding (X.690 §8.1.3.5, §10.1, CERT-3, CERT-4)" do
      it "refuses 5-byte lengths, lengths above Int32::MAX, and leading zero bytes (CERT-3)" do
        # 4 length bytes exceeding Int32::MAX (0x80000000 = 2^31) -> refused before overrun check.
        over_int32 = Bytes[0x04_u8, 0x84_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(over_int32).read_octet_string
        end
        error.message.should eq("a length past the input (at byte 6)")

        # One step above 4 length bytes: 5 length bytes (0x85 ...) -> refused.
        five_len_bytes = Bytes[0x04_u8, 0x85_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(five_len_bytes).read_octet_string
        end
        error.message.should eq("a length of 5 bytes (at byte 2)")

        # Leading zero byte in long-form length (0x82 0x00 0x80) -> refused.
        leading_zero = Bytes[0x04_u8, 0x82_u8, 0x00_u8, 0x80_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(leading_zero).read_octet_string
        end
        error.message.should eq("a length with a leading zero byte (at byte 3)")
      end

      it "refuses long-form 127 and indefinite lengths (CERT-4)" do
        # One step below long-form minimum: 127 in long form (0x81 0x7f) -> refused.
        long_127 = Bytes.new(3 + 127, 0x33_u8)
        long_127[0] = 0x04_u8
        long_127[1] = 0x81_u8
        long_127[2] = 0x7f_u8
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(long_127).read_octet_string
        end
        error.message.should eq("a length under 128 in the long form (at byte 3)")

        # Indefinite length (0x80) -> refused.
        indefinite = Bytes[0x30_u8, 0x80_u8, 0x00_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(indefinite).read_element
        end
        error.message.should eq("an indefinite length (BER, not DER) (at byte 2)")
      end
    end
  end

  describe "#read_element" do
    it "reads a low-form context-specific primitive element" do
      element = Beryl::Encoding::DER::Reader.new(Bytes[0x80_u8, 0x01_u8, 0x2a_u8]).read_element
      element.tag.number.should eq(0_u32)
      element.content.should eq(Bytes[0x2a_u8])
    end

    context "at the boundary: DER tag numbers (X.690 §8.1.2.4, CERT-5)" do
      it "accepts low-form tag 30 and high-tag form from 31 up to 4 base-128 groups (CERT-5)" do
        # Largest low-form tag number: 30 (context-specific primitive 0x9e).
        tag_30 = Beryl::Encoding::DER::Reader.new(Bytes[0x9e_u8, 0x00_u8]).read_element
        tag_30.tag.number.should eq(30_u32)

        # Smallest valid high-tag number: 31 (context-specific primitive 0x9f 0x1f).
        tag_31 = Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x1f_u8, 0x00_u8]).read_element
        tag_31.tag.number.should eq(31_u32)

        # Largest valid group count: 4 base-128 groups (28 bits = 0x0fff_ffff).
        tag_4_groups = Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8, 0x00_u8]).read_element
        tag_4_groups.tag.number.should eq(0x0fff_ffff_u32)
      end
    end

    context "just past the boundary: DER tag numbers (X.690 §8.1.2.4, CERT-5)" do
      it "refuses high-tag 30, leading 0x80, and 5 base-128 groups (CERT-5)" do
        # One step below: 30 in long form (0x9f 0x1e) -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x1e_u8, 0x00_u8]).read_element
        end
        error.message.should eq("a tag number below 31 in the long form (at byte 2)")

        # Leading zero group (0x80) -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x80_u8, 0x1f_u8, 0x00_u8]).read_element
        end
        error.message.should eq("a tag number has a leading zero group (at byte 2)")

        # One step above: 5 base-128 groups -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8, 0x00_u8]).read_element
        end
        error.message.should eq("a tag number longer than 4 groups (at byte 6)")
      end
    end
  end

  describe "#read_small_integer" do
    it "reads a minimal positive integer" do
      Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x01_u8, 0x2a_u8]).read_small_integer.should eq(42_i64)
    end

    context "at the boundary: DER INTEGER length (X.690 §8.3.1, §8.3.2, CERT-6)" do
      it "accepts 1-byte and 8-byte minimal integers (CERT-6)" do
        # Smallest valid: 1 byte (0x00 -> 0).
        Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x01_u8, 0x00_u8]).read_small_integer.should eq(0_i64)
        Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x01_u8, 0x00_u8]).read_integer_bytes.should eq(Bytes[0x00_u8])

        # Largest valid small integer: 8 bytes (Int64::MAX and Int64::MIN).
        max_int64 = Bytes[0x02_u8, 0x08_u8, 0x7f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8]
        Beryl::Encoding::DER::Reader.new(max_int64).read_small_integer.should eq(Int64::MAX)

        min_int64 = Bytes[0x02_u8, 0x08_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
        Beryl::Encoding::DER::Reader.new(min_int64).read_small_integer.should eq(Int64::MIN)
      end
    end

    context "just past the boundary: DER INTEGER length (X.690 §8.3.1, §8.3.2, CERT-6)" do
      it "refuses 0-byte and 9-byte integers (CERT-6)" do
        # One step below: 0 content bytes -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_small_integer
        end
        error.message.should eq("an INTEGER has no contents (at byte 0)")

        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_integer_bytes
        end
        error.message.should eq("an INTEGER has no contents (at byte 0)")

        # One step above: 9 bytes -> refused.
        nine_bytes = Bytes[0x02_u8, 0x09_u8, 0x00_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(nine_bytes).read_small_integer
        end
        error.message.should eq("the INTEGER does not fit in 64 bits (at byte 0)")
      end
    end
  end

  describe "#read_boolean" do
    it "reads a DER BOOLEAN element" do
      Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0xff_u8]).read_boolean.should be_true
    end

    context "at the boundary: DER BOOLEAN length and value (X.690 §8.2.1, §11.1, CERT-7)" do
      it "accepts 1-byte 0x00 and 0xFF booleans (CERT-7)" do
        Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0x00_u8]).read_boolean.should be_false
        Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0xff_u8]).read_boolean.should be_true
      end
    end

    context "just past the boundary: DER BOOLEAN length and value (X.690 §8.2.1, §11.1, CERT-7)" do
      it "refuses 0-byte, 2-byte, and non-DER boolean values (CERT-7)" do
        # One step below: 0 bytes -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x00_u8]).read_boolean
        end
        error.message.should eq("a BOOLEAN has one content byte (at byte 0)")

        # One step above: 2 bytes -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x02_u8, 0xff_u8, 0xff_u8]).read_boolean
        end
        error.message.should eq("a BOOLEAN has one content byte (at byte 0)")

        # Non-DER value (0x01) -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0x01_u8]).read_boolean
        end
        error.message.should eq("a DER BOOLEAN is 0x00 or 0xFF (at byte 0)")
      end
    end
  end

  describe "#read_object_identifier" do
    it "reads a standard DER OBJECT IDENTIFIER" do
      Beryl::Encoding::DER::Reader.new(DerWriter.object_identifier("1.2.840.113549.1.1.11")).read_object_identifier.to_s.should eq("1.2.840.113549.1.1.11")
    end

    context "at the boundary: DER OBJECT IDENTIFIER arcs (X.690 §8.19.2, CERT-8)" do
      it "accepts 1-byte and 9-group OID arcs (CERT-8)" do
        # Smallest valid: 1 content byte (0x2a = 1.2).
        Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x01_u8, 0x2a_u8]).read_object_identifier.encoded.should eq(Bytes[0x2a_u8])

        # Largest valid arc: 9 base-128 groups (63 bits).
        nine_groups = Bytes[0x06_u8, 0x0a_u8, 0x2a_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8]
        Beryl::Encoding::DER::Reader.new(nine_groups).read_object_identifier.encoded.size.should eq(10)
      end
    end

    context "just past the boundary: DER OBJECT IDENTIFIER arcs (X.690 §8.19.2, CERT-8)" do
      it "refuses empty, 10-group, leading-zero, and unterminated OIDs (CERT-8)" do
        # One step below: 0 content bytes -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x00_u8]).read_object_identifier
        end
        error.message.should eq("an OBJECT IDENTIFIER has no contents (at byte 0)")

        # One step above: 10 base-128 groups -> refused.
        ten_groups = Bytes[0x06_u8, 0x0b_u8, 0x2a_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8]
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(ten_groups).read_object_identifier
        end
        error.message.should eq("an OBJECT IDENTIFIER arc longer than 63 bits (at byte 0)")

        # Leading zero group (0x80) -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x03_u8, 0x2a_u8, 0x80_u8, 0x01_u8]).read_object_identifier
        end
        error.message.should eq("an OBJECT IDENTIFIER arc has a leading zero group (at byte 0)")

        # Final byte with continuation bit set -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x02_u8, 0x2a_u8, 0x81_u8]).read_object_identifier
        end
        error.message.should eq("an OBJECT IDENTIFIER ends inside an arc (at byte 0)")
      end
    end
  end

  describe "#read_bit_string" do
    it "reads a byte-aligned DER BIT STRING" do
      bit_string = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x00_u8, 0xab_u8]).read_bit_string
      bit_string.unused_bit_count.should eq(0)
      bit_string.bytes.should eq(Bytes[0xab_u8])
    end

    context "at the boundary: DER BIT STRING unused bits (X.690 §8.6.2.2, §11.2.1, CERT-9)" do
      it "accepts 0 and 7 unused bits and an empty BIT STRING with 0 unused bits (CERT-9)" do
        # Smallest valid unused count: 0.
        zero_unused = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x00_u8, 0xff_u8]).read_bit_string
        zero_unused.unused_bit_count.should eq(0)
        zero_unused.bytes.should eq(Bytes[0xff_u8])

        # Largest valid unused count: 7 (low 7 bits zero -> 0x80).
        seven_unused = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x07_u8, 0x80_u8]).read_bit_string
        seven_unused.unused_bit_count.should eq(7)
        seven_unused.bytes.should eq(Bytes[0x80_u8])

        # Empty BIT STRING with 0 unused bits -> accepted.
        empty_bit_string = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x01_u8, 0x00_u8]).read_bit_string
        empty_bit_string.bytes.should be_empty
        empty_bit_string.unused_bit_count.should eq(0)
      end
    end

    context "just past the boundary: DER BIT STRING unused bits (X.690 §8.6.2.2, §11.2.1, CERT-9)" do
      it "refuses 8 unused bits, non-zero unused bits, empty with unused bits, and 0 content bytes (CERT-9)" do
        # One step above: 8 unused bits -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x08_u8, 0x00_u8]).read_bit_string
        end
        error.message.should eq("a BIT STRING with more than 7 unused bits (at byte 0)")

        # Non-zero unused bit in final byte -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x07_u8, 0x81_u8]).read_bit_string
        end
        error.message.should eq("a BIT STRING whose unused bits are not zero (at byte 0)")

        # Empty BIT STRING with 1 unused bit -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x01_u8, 0x01_u8]).read_bit_string
        end
        error.message.should eq("an empty BIT STRING with unused bits (at byte 0)")

        # No contents at all (0 bytes) -> refused.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x00_u8]).read_bit_string
        end
        error.message.should eq("a BIT STRING has no contents (at byte 0)")
      end
    end
  end

  describe "#read_time" do
    it "reads a DER UTCTime value in UTC" do
      Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "260615120000Z")).read_time.should eq(Time.utc(2026, 6, 15, 12, 0, 0))
    end

    context "at the boundary: UTCTime and GeneralizedTime rules (RFC 5280 §4.1.2.5, CERT-10, CERT-11)" do
      it "enforces the UTCTime two-digit year pivot at 49 / 50 (CERT-10)" do
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "000101000000Z")).read_time.should eq(Time.utc(2000, 1, 1, 0, 0, 0))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "491231235959Z")).read_time.should eq(Time.utc(2049, 12, 31, 23, 59, 59))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "500101000000Z")).read_time.should eq(Time.utc(1950, 1, 1, 0, 0, 0))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "991231235959Z")).read_time.should eq(Time.utc(1999, 12, 31, 23, 59, 59))
      end

      it "accepts valid UTCTime and GeneralizedTime field boundaries (CERT-11)" do
        # Valid field edges: year 0001/9999, month 01/12, day 01/28/29(leap)/31, hour 00/23, minute 00/59, second 00/59.
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "260101000000Z")).read_time.should eq(Time.utc(2026, 1, 1, 0, 0, 0))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "261231235959Z")).read_time.should eq(Time.utc(2026, 12, 31, 23, 59, 59))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "240229235959Z")).read_time.should eq(Time.utc(2024, 2, 29, 23, 59, 59))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "00010101000000Z")).read_time.should eq(Time.utc(1, 1, 1, 0, 0, 0))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "99991231235959Z")).read_time.should eq(Time.utc(9999, 12, 31, 23, 59, 59))
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "20240229235959Z")).read_time.should eq(Time.utc(2024, 2, 29, 23, 59, 59))
      end
    end

    context "just past the boundary: UTCTime and GeneralizedTime rules (RFC 5280 §4.1.2.5, CERT-11)" do
      it "refuses out-of-range fields, wrong lengths, missing Z, and non-digits (CERT-11)" do
        # Out-of-range fields: month 00/13, day 00/32/non-leap Feb 29, hour 24, minute 60, second 60, year 0000.
        {"260001000000Z", "261301000000Z", "260100000000Z", "260132000000Z", "250229000000Z", "260101240000Z", "260101006000Z", "260101000060Z"}.each do |bad_utc|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, bad_utc)).read_time
          end
          error.message.should eq("a time field is out of range (at byte 0)")
        end

        {"00000101000000Z", "20250229000000Z"}.each do |bad_gen|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, bad_gen)).read_time
          end
          error.message.should eq("a time field is out of range (at byte 0)")
        end

        # Wrong lengths (12 / 14 chars for UTCTime; 14 / 16 chars & fractional seconds for GeneralizedTime) and missing Z.
        {"26010100000Z", "2601010000000Z", "260101000000X"}.each do |bad_utc_shape|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, bad_utc_shape)).read_time
          end
          error.message.should eq("a UTCTime is YYMMDDHHMMSSZ (at byte 0)")
        end

        {"2026010100000Z", "202601010000000Z", "20260101000000.0Z", "20260101000000X"}.each do |bad_gen_shape|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, bad_gen_shape)).read_time
          end
          error.message.should eq("a GeneralizedTime is YYYYMMDDHHMMSSZ (at byte 0)")
        end

        # Non-digit character in a digit position.
        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "260a01000000Z")).read_time
        end
        error.message.should eq("a time has a character that is not a digit (at byte 0)")

        error = expect_raises(Beryl::Encoding::MalformedEncoding) do
          Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "20260a01000000Z")).read_time
        end
        error.message.should eq("a time has a character that is not a digit (at byte 0)")
      end
    end
  end
end

describe Beryl::Encoding::PEM do
  describe ".decode_blocks" do
    it "decodes a canonical PEM block" do
      blocks = Beryl::Encoding::PEM.decode_blocks("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")
      blocks.size.should eq(1)
      blocks.first.label.should eq("CERTIFICATE")
      blocks.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
    end

    context "at the boundary: PEM text size, labels, and base64 padding (RFC 7468 §2-3, RFC 4648 §3.5, CERT-12, CERT-13, CERT-14)" do
      it "accepts empty text and text of exactly 4,194,304 bytes (CERT-12)" do
        Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE.should eq(4 * 1024 * 1024)

        # Smallest valid: empty text returns no blocks.
        Beryl::Encoding::PEM.decode_blocks("").should be_empty

        # Largest valid: exactly 4,194,304 bytes (a valid block preceded by a padding line).
        block = Beryl::Encoding::PEM.encode(Bytes[1_u8, 2_u8, 3_u8], label: "CERTIFICATE")
        exact_limit = (" " * (Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE - block.bytesize - 1)) + "\n" + block
        exact_limit.bytesize.should eq(Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE)
        decoded = Beryl::Encoding::PEM.decode_blocks(exact_limit)
        decoded.size.should eq(1)
        decoded.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
      end

      it "accepts allowed label characters and an empty label (CERT-13)" do
        # Valid labels using letters, digits, space, hyphen and '#'.
        {"X509 CRL", "RSA PRIVATE KEY", "PKCS#8-KEY 1", ""}.each do |label|
          pem = "-----BEGIN #{label}-----\nAQID\n-----END #{label}-----\n"
          blocks = Beryl::Encoding::PEM.decode_blocks(pem)
          blocks.size.should eq(1)
          blocks.first.label.should eq(label)
          blocks.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
        end
      end

      it "accepts empty bodies and 0, 1, or 2 canonical base64 padding characters (CERT-14)" do
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\n-----END T-----\n").first.bytes.should be_empty
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQID\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQI=\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8])
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQ==\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8])
      end
    end

    context "just past the boundary: PEM text size, labels, and base64 padding (RFC 7468 §2-3, RFC 4648 §3.5, CERT-12, CERT-13, CERT-14)" do
      it "refuses text of 4,194,305 bytes with LimitExceeded (CERT-12)" do
        block = Beryl::Encoding::PEM.encode(Bytes[1_u8, 2_u8, 3_u8], label: "CERTIFICATE")
        over_limit = (" " * (Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE - block.bytesize)) + "\n" + block
        over_limit.bytesize.should eq(Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE + 1)
        error = expect_raises(Beryl::Encoding::LimitExceeded) do
          Beryl::Encoding::PEM.decode_blocks(over_limit)
        end
        error.message.should eq("the PEM text has 4194305 bytes; the limit is 4194304")
      end

      it "refuses disallowed label characters and malformed encapsulation boundaries (CERT-13)" do
        # Disallowed characters ('_', '.', '@') -> MalformedEncoding.
        {"BAD_LABEL", "BAD.LABEL", "BAD@LABEL"}.each do |bad_label|
          pem = "-----BEGIN #{bad_label}-----\nAQID\n-----END #{bad_label}-----\n"
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::PEM.decode_blocks(pem)
          end
          error.message.should eq("a label with characters RFC 7468 does not allow (line 1) (at byte 0)")
        end

        # Boundary line not ending in five hyphens or shorter than prefix + 5 hyphens -> MalformedEncoding.
        {"-----BEGIN CERTIFICATE----", "-----BEGIN ----"}.each do |bad_boundary|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::PEM.decode_blocks("#{bad_boundary}\nAQID\n-----END CERTIFICATE-----\n")
          end
          error.message.should eq("a malformed encapsulation boundary (line 1) (at byte 0)")
        end
      end

      it "refuses unpadded groups, extra or misplaced '=', and non-canonical padding bits (CERT-14)" do
        # Not padded to whole 4-char groups (3 chars), 3 '=' padding chars, or misplaced '=' -> refused.
        {"AQ=", "A===", "A=AA"}.each do |bad_padding|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\n#{bad_padding}\n-----END T-----\n")
          end
          error.message.should eq("a block's base64 is not padded to whole groups (before line 3) (at byte 0)")
        end

        # Non-canonical base64 (non-zero padding bits: AR== decodes to 0x01 whose canonical encoding is AQ==;
        # AQJ= decodes to 0x01 0x02 whose canonical encoding is AQI=).
        {"AR==", "AQJ="}.each do |non_canonical|
          error = expect_raises(Beryl::Encoding::MalformedEncoding) do
            Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\n#{non_canonical}\n-----END T-----\n")
          end
          error.message.should eq("a block's base64 is not in its canonical form (before line 3) (at byte 0)")
        end
      end
    end
  end
end

private def build_raw_alg_mismatch_certificate(inner_algorithm : Bytes, outer_algorithm : Bytes) : Bytes
  key = Beryl::Crypto::V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(key.public_key)
  now = Time.unix(Time.utc.to_unix)
  tbs = DerWriter.sequence(
    DerWriter.context(0, DerWriter.small_integer(2)),
    DerWriter.small_integer(1),
    inner_algorithm,
    TestCertificateAuthority.name("Alg Match CA"),
    DerWriter.sequence(TestCertificateAuthority.time(now - 1.hour), TestCertificateAuthority.time(now + 1.day)),
    TestCertificateAuthority.name("alg.example.com"),
    spki,
  )
  signature = key.sign(tbs)
  DerWriter.sequence(tbs, outer_algorithm, DerWriter.element(0x03_u8, Bytes[0_u8] + signature))
end

describe Beryl::Certificates::Certificate do
  describe ".new" do
    it "parses a certificate whose inner and outer signature AlgorithmIdentifier bytes match (CERT-42)" do
      ecdsa_sha256 = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
      Beryl::Certificates::Certificate.new(build_raw_alg_mismatch_certificate(ecdsa_sha256, ecdsa_sha256))
        .signature_algorithm.encoded.should eq(ecdsa_sha256)
    end

    context "at the boundary: identical inner and outer AlgorithmIdentifier encodings (RFC 5280 §4.1.1.2, CERT-42)" do
      it "accepts identical sha256WithRSAEncryption with NULL parameters in both places" do
        rsa_sha256_null = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"), DerWriter.element(0x05_u8, Bytes.empty))
        Beryl::Certificates::Certificate.new(build_raw_alg_mismatch_certificate(rsa_sha256_null, rsa_sha256_null))
          .signature_algorithm.encoded.should eq(rsa_sha256_null)
      end
    end

    context "just past the boundary: differing inner and outer signature AlgorithmIdentifiers (RFC 5280 §4.1.1.2, CERT-42)" do
      it "refuses differing OIDs and NULL-vs-absent parameters with the exact MalformedCertificate message" do
        ecdsa_sha256 = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
        ecdsa_sha384 = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.3"))
        rsa_sha256_null = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"), DerWriter.element(0x05_u8, Bytes.empty))
        rsa_sha256_bare = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"))
        expected_error = "the signature algorithm differs inside and outside the signed part (RFC 5280 §4.1.1.2)"

        error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          Beryl::Certificates::Certificate.new(build_raw_alg_mismatch_certificate(ecdsa_sha256, ecdsa_sha384))
        end
        error.message.should eq(expected_error)

        param_error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          Beryl::Certificates::Certificate.new(build_raw_alg_mismatch_certificate(rsa_sha256_null, rsa_sha256_bare))
        end
        param_error.message.should eq(expected_error)
      end
    end
  end
end
