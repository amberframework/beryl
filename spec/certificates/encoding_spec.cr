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

private def encode_der_time_element(tag_byte : UInt8, text : String) : Bytes
  bytes = text.to_slice
  encoded = Bytes.new(2 + bytes.size)
  encoded[0] = tag_byte
  encoded[1] = bytes.size.to_u8
  bytes.copy_to(encoded[2, bytes.size])
  encoded
end

describe "ITU-T X.690 DER and RFC 7468 PEM boundary limits (CERT-3..CERT-14, part of #190)" do
  it "enforces DER long-form length byte count of 1 to 4 and value <= Int32::MAX (CERT-3)" do
    # Smallest valid long-form length: 1 length byte (0x81 0x80) with 128 content bytes.
    one_len_byte = Bytes.new(3 + 128, 0xaa_u8)
    one_len_byte[0] = 0x04_u8
    one_len_byte[1] = 0x81_u8
    one_len_byte[2] = 0x80_u8
    Beryl::Encoding::DER::Reader.new(one_len_byte).read_octet_string.size.should eq(128)

    # Largest valid length byte count: 4 length bytes (0x84 0x01 0x00 0x00 0x00).
    # Header is accepted and fails only on remaining input length (proving 4 bytes was allowed).
    four_len_bytes = Bytes[0x04_u8, 0x84_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(four_len_bytes).read_octet_string
    end
    error.message.should eq("the length 16777216 runs past the 0 bytes left (at byte 0)")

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

  it "enforces DER shortest-form length cutoff at 127 / 128 and refuses indefinite length (CERT-4)" do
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

  it "enforces DER high-tag-number form of >= 31 and at most 4 base-128 groups with no leading 0x80 (CERT-5)" do
    # Smallest valid high-tag number: 31 (context-specific primitive 0x9f 0x1f).
    tag_31 = Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x1f_u8, 0x00_u8]).read_element
    tag_31.tag.number.should eq(31_u32)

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

    # Largest valid group count: 4 base-128 groups (28 bits = 0x0fff_ffff).
    tag_4_groups = Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8, 0x00_u8]).read_element
    tag_4_groups.tag.number.should eq(0x0fff_ffff_u32)

    # One step above: 5 base-128 groups -> refused.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x9f_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8, 0x00_u8]).read_element
    end
    error.message.should eq("a tag number longer than 4 groups (at byte 6)")
  end

  it "enforces DER INTEGER of at least 1 byte and small integers of at most 8 bytes (CERT-6)" do
    # Smallest valid: 1 byte (0x00 -> 0).
    Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x01_u8, 0x00_u8]).read_small_integer.should eq(0_i64)

    # One step below: 0 content bytes -> refused.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_small_integer
    end
    error.message.should eq("an INTEGER has no contents (at byte 0)")
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_integer_bytes
    end
    error.message.should eq("an INTEGER has no contents (at byte 0)")

    # Largest valid small integer: 8 bytes (Int64::MAX).
    max_int64 = Bytes[0x02_u8, 0x08_u8, 0x7f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8]
    Beryl::Encoding::DER::Reader.new(max_int64).read_small_integer.should eq(Int64::MAX)

    # One step above: 9 bytes -> refused.
    nine_bytes = Bytes[0x02_u8, 0x09_u8, 0x00_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(nine_bytes).read_small_integer
    end
    error.message.should eq("the INTEGER does not fit in 64 bits (at byte 0)")
  end

  it "enforces DER BOOLEAN of exactly 1 content byte (0x00 or 0xFF) (CERT-7)" do
    Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0x00_u8]).read_boolean.should be_false
    Beryl::Encoding::DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0xff_u8]).read_boolean.should be_true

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

  it "enforces OBJECT IDENTIFIER non-empty, terminated, and at most 9 base-128 groups per arc (CERT-8)" do
    # Smallest valid: 1 content byte (0x2a = 1.2).
    Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x01_u8, 0x2a_u8]).read_object_identifier.encoded.should eq(Bytes[0x2a_u8])

    # One step below: 0 content bytes -> refused.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x00_u8]).read_object_identifier
    end
    error.message.should eq("an OBJECT IDENTIFIER has no contents (at byte 0)")

    # Largest valid arc: 9 base-128 groups (63 bits).
    nine_groups = Bytes[0x06_u8, 0x0a_u8, 0x2a_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8]
    Beryl::Encoding::DER::Reader.new(nine_groups).read_object_identifier.encoded.size.should eq(10)

    # One step above: 10 base-128 groups -> refused.
    ten_groups = Bytes[0x06_u8, 0x0b_u8, 0x2a_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8]
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(ten_groups).read_object_identifier
    end
    error.message.should eq("an OBJECT IDENTIFIER arc longer than 63 bits (at byte 0)")

    # Final byte with continuation bit set -> refused.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x06_u8, 0x02_u8, 0x2a_u8, 0x81_u8]).read_object_identifier
    end
    error.message.should eq("an OBJECT IDENTIFIER ends inside an arc (at byte 0)")
  end

  it "enforces BIT STRING unused-bit count of 0 to 7, zero unused bits, and empty rules (CERT-9)" do
    # Smallest valid unused count: 0.
    zero_unused = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x00_u8, 0xff_u8]).read_bit_string
    zero_unused.unused_bit_count.should eq(0)
    zero_unused.bytes.should eq(Bytes[0xff_u8])

    # Largest valid unused count: 7 (low 7 bits zero -> 0x80).
    seven_unused = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x07_u8, 0x80_u8]).read_bit_string
    seven_unused.unused_bit_count.should eq(7)
    seven_unused.bytes.should eq(Bytes[0x80_u8])

    # One step above: 8 unused bits -> refused.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x08_u8, 0x00_u8]).read_bit_string
    end
    error.message.should eq("a BIT STRING with more than 7 unused bits (at byte 0)")

    # Empty BIT STRING with 0 unused bits -> accepted; with 1 unused bit -> refused.
    empty_bit_string = Beryl::Encoding::DER::Reader.new(Bytes[0x03_u8, 0x01_u8, 0x00_u8]).read_bit_string
    empty_bit_string.bytes.should be_empty
    empty_bit_string.unused_bit_count.should eq(0)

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

  it "enforces the UTCTime two-digit year pivot at 49 / 50 (CERT-10)" do
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "000101000000Z")).read_time.should eq(Time.utc(2000, 1, 1, 0, 0, 0))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "491231235959Z")).read_time.should eq(Time.utc(2049, 12, 31, 23, 59, 59))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "500101000000Z")).read_time.should eq(Time.utc(1950, 1, 1, 0, 0, 0))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "991231235959Z")).read_time.should eq(Time.utc(1999, 12, 31, 23, 59, 59))
  end

  it "enforces UTCTime and GeneralizedTime field ranges, lengths and digit checks (CERT-11)" do
    # Valid field edges: month 01 & 12, day 01 & 31, hour 00 & 23, minute 00 & 59, second 00 & 59.
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "260101000000Z")).read_time.should eq(Time.utc(2026, 1, 1, 0, 0, 0))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, "261231235959Z")).read_time.should eq(Time.utc(2026, 12, 31, 23, 59, 59))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "20260101000000Z")).read_time.should eq(Time.utc(2026, 1, 1, 0, 0, 0))
    Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "20261231235959Z")).read_time.should eq(Time.utc(2026, 12, 31, 23, 59, 59))

    # Out-of-range fields: month 00/13, day 00/32, hour 24, minute 60, second 60, year 0000.
    {"260001000000Z", "261301000000Z", "260100000000Z", "260132000000Z", "260101240000Z", "260101006000Z", "260101000060Z"}.each do |bad_utc|
      error = expect_raises(Beryl::Encoding::MalformedEncoding) do
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, bad_utc)).read_time
      end
      error.message.should eq("a time field is out of range (at byte 0)")
    end

    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x18_u8, "00000101000000Z")).read_time
    end
    error.message.should eq("a time field is out of range (at byte 0)")

    # Wrong lengths (12 / 14 chars for UTCTime; 14 / 16 chars & fractional seconds for GeneralizedTime).
    {"26010100000Z", "2601010000000Z", "260101000000X"}.each do |bad_utc_shape|
      error = expect_raises(Beryl::Encoding::MalformedEncoding) do
        Beryl::Encoding::DER::Reader.new(encode_der_time_element(0x17_u8, bad_utc_shape)).read_time
      end
      error.message.should eq("a UTCTime is YYMMDDHHMMSSZ (at byte 0)")
    end

    {"2026010100000Z", "202601010000000Z", "20260101000000.0Z"}.each do |bad_gen_shape|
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
  end

  it "enforces the PEM 4 MiB text size limit (CERT-12)" do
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

    # One step above: 4,194,305 bytes raises LimitExceeded.
    over_limit = " " + exact_limit
    over_limit.bytesize.should eq(Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE + 1)
    error = expect_raises(Beryl::Encoding::LimitExceeded) do
      Beryl::Encoding::PEM.decode_blocks(over_limit)
    end
    error.message.should eq("the PEM text has 4194305 bytes; the limit is 4194304")
  end

  it "enforces PEM encapsulation boundary form and allowed label characters (CERT-13)" do
    # Valid labels using letters, digits, space, hyphen and '#'.
    {"X509 CRL", "RSA PRIVATE KEY", "PKCS#8-KEY 1", ""}.each do |label|
      pem = "-----BEGIN #{label}-----\nAQID\n-----END #{label}-----\n"
      blocks = Beryl::Encoding::PEM.decode_blocks(pem)
      blocks.size.should eq(1)
      blocks.first.label.should eq(label)
      blocks.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
    end

    # Disallowed characters ('_', '.', '@') -> MalformedEncoding.
    {"BAD_LABEL", "BAD.LABEL", "BAD@LABEL"}.each do |bad_label|
      pem = "-----BEGIN #{bad_label}-----\nAQID\n-----END #{bad_label}-----\n"
      error = expect_raises(Beryl::Encoding::MalformedEncoding) do
        Beryl::Encoding::PEM.decode_blocks(pem)
      end
      error.message.should eq("a label with characters RFC 7468 does not allow (line 1) (at byte 0)")
    end

    # Boundary line not ending in five hyphens -> MalformedEncoding.
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::PEM.decode_blocks("-----BEGIN CERTIFICATE----\nAQID\n-----END CERTIFICATE-----\n")
    end
    error.message.should eq("a malformed encapsulation boundary (line 1) (at byte 0)")
  end

  it "enforces strict PEM base64 group padding and canonical form (CERT-14)" do
    # Valid: no padding (AQID -> 3 bytes), 1 '=' (AQI= -> 2 bytes), 2 '=' (AQ== -> 1 byte).
    Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQID\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
    Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQI=\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8])
    Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQ==\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8])

    # Not padded to whole 4-char groups (3 chars) or 3 '=' padding chars -> refused.
    {"AQ=", "A===", "A=AA"}.each do |bad_padding|
      error = expect_raises(Beryl::Encoding::MalformedEncoding) do
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\n#{bad_padding}\n-----END T-----\n")
      end
      error.message.should eq("a block's base64 is not padded to whole groups (before line 3) (at byte 0)")
    end

    # Non-canonical base64 (non-zero padding bits: AR== decodes to 0x01 whose canonical encoding is AQ==).
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAR==\n-----END T-----\n")
    end
    error.message.should eq("a block's base64 is not in its canonical form (before line 3) (at byte 0)")
    error = expect_raises(Beryl::Encoding::MalformedEncoding) do
      Beryl::Encoding::PEM.decode_blocks("-----BEGIN T-----\nAQJ=\n-----END T-----\n")
    end
    error.message.should eq("a block's base64 is not in its canonical form (before line 3) (at byte 0)")
  end
end
