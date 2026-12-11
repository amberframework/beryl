require "../spec_helper"

private alias DER = Beryl::Encoding::DER
private alias PEM = Beryl::Encoding::PEM

private def encode_der_time(tag_byte : UInt8, text : String) : Bytes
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
    DER::Reader.new(one_len_byte).read_octet_string.size.should eq(128)

    # Largest valid length byte count: 4 length bytes (0x84 0x01 0x00 0x00 0x00).
    # Header is accepted and fails only on remaining input length (proving 4 bytes was allowed).
    four_len_bytes = Bytes[0x04_u8, 0x84_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "the length 16777216 runs past the 0 bytes left (at byte 0)") do
      DER::Reader.new(four_len_bytes).read_octet_string
    end

    # 4 length bytes exceeding Int32::MAX (0x80000000 = 2^31) -> refused before overrun check.
    over_int32 = Bytes[0x04_u8, 0x84_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "a length past the input (at byte 6)") do
      DER::Reader.new(over_int32).read_octet_string
    end

    # One step above 4 length bytes: 5 length bytes (0x85 ...) -> refused.
    five_len_bytes = Bytes[0x04_u8, 0x85_u8, 0x01_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "a length of 5 bytes (at byte 2)") do
      DER::Reader.new(five_len_bytes).read_octet_string
    end

    # Leading zero byte in long-form length (0x82 0x00 0x80) -> refused.
    leading_zero = Bytes[0x04_u8, 0x82_u8, 0x00_u8, 0x80_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "a length with a leading zero byte (at byte 3)") do
      DER::Reader.new(leading_zero).read_octet_string
    end
  end

  it "enforces DER shortest-form length cutoff at 127 / 128 and refuses indefinite length (CERT-4)" do
    # Largest short-form length: 127 (0x7f).
    short_127 = Bytes.new(2 + 127, 0x11_u8)
    short_127[0] = 0x04_u8
    short_127[1] = 0x7f_u8
    DER::Reader.new(short_127).read_octet_string.size.should eq(127)

    # Smallest long-form length: 128 (0x81 0x80).
    long_128 = Bytes.new(3 + 128, 0x22_u8)
    long_128[0] = 0x04_u8
    long_128[1] = 0x81_u8
    long_128[2] = 0x80_u8
    DER::Reader.new(long_128).read_octet_string.size.should eq(128)

    # One step below long-form minimum: 127 in long form (0x81 0x7f) -> refused.
    long_127 = Bytes.new(3 + 127, 0x33_u8)
    long_127[0] = 0x04_u8
    long_127[1] = 0x81_u8
    long_127[2] = 0x7f_u8
    expect_raises(Beryl::Encoding::MalformedEncoding, "a length under 128 in the long form (at byte 3)") do
      DER::Reader.new(long_127).read_octet_string
    end

    # Indefinite length (0x80) -> refused.
    indefinite = Bytes[0x30_u8, 0x80_u8, 0x00_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "an indefinite length (BER, not DER) (at byte 2)") do
      DER::Reader.new(indefinite).read_element
    end
  end

  it "enforces DER high-tag-number form of >= 31 and at most 4 base-128 groups with no leading 0x80 (CERT-5)" do
    # Smallest valid high-tag number: 31 (context-specific primitive 0x9f 0x1f).
    tag_31 = DER::Reader.new(Bytes[0x9f_u8, 0x1f_u8, 0x00_u8]).read_element
    tag_31.tag.number.should eq(31_u32)

    # One step below: 30 in long form (0x9f 0x1e) -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a tag number below 31 in the long form (at byte 2)") do
      DER::Reader.new(Bytes[0x9f_u8, 0x1e_u8, 0x00_u8]).read_element
    end

    # Leading zero group (0x80) -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a tag number has a leading zero group (at byte 2)") do
      DER::Reader.new(Bytes[0x9f_u8, 0x80_u8, 0x1f_u8, 0x00_u8]).read_element
    end

    # Largest valid group count: 4 base-128 groups (28 bits = 0x0fff_ffff).
    tag_4_groups = DER::Reader.new(Bytes[0x9f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8, 0x00_u8]).read_element
    tag_4_groups.tag.number.should eq(0x0fff_ffff_u32)

    # One step above: 5 base-128 groups -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a tag number longer than 4 groups (at byte 6)") do
      DER::Reader.new(Bytes[0x9f_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8, 0x00_u8]).read_element
    end
  end

  it "enforces DER INTEGER of at least 1 byte and small integers of at most 8 bytes (CERT-6)" do
    # Smallest valid: 1 byte (0x00 -> 0).
    DER::Reader.new(Bytes[0x02_u8, 0x01_u8, 0x00_u8]).read_small_integer.should eq(0_i64)

    # One step below: 0 content bytes -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "an INTEGER has no contents (at byte 0)") do
      DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_small_integer
    end
    expect_raises(Beryl::Encoding::MalformedEncoding, "an INTEGER has no contents (at byte 0)") do
      DER::Reader.new(Bytes[0x02_u8, 0x00_u8]).read_integer_bytes
    end

    # Largest valid small integer: 8 bytes (Int64::MAX).
    max_int64 = Bytes[0x02_u8, 0x08_u8, 0x7f_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8]
    DER::Reader.new(max_int64).read_small_integer.should eq(Int64::MAX)

    # One step above: 9 bytes -> refused.
    nine_bytes = Bytes[0x02_u8, 0x09_u8, 0x00_u8, 0x80_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "the INTEGER does not fit in 64 bits (at byte 0)") do
      DER::Reader.new(nine_bytes).read_small_integer
    end
  end

  it "enforces DER BOOLEAN of exactly 1 content byte (0x00 or 0xFF) (CERT-7)" do
    DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0x00_u8]).read_boolean.should be_false
    DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0xff_u8]).read_boolean.should be_true

    # One step below: 0 bytes -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a BOOLEAN has one content byte (at byte 0)") do
      DER::Reader.new(Bytes[0x01_u8, 0x00_u8]).read_boolean
    end

    # One step above: 2 bytes -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a BOOLEAN has one content byte (at byte 0)") do
      DER::Reader.new(Bytes[0x01_u8, 0x02_u8, 0xff_u8, 0xff_u8]).read_boolean
    end

    # Non-DER value (0x01) -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a DER BOOLEAN is 0x00 or 0xFF (at byte 0)") do
      DER::Reader.new(Bytes[0x01_u8, 0x01_u8, 0x01_u8]).read_boolean
    end
  end

  it "enforces OBJECT IDENTIFIER non-empty, terminated, and at most 9 base-128 groups per arc (CERT-8)" do
    # Smallest valid: 1 content byte (0x2a = 1.2).
    DER::Reader.new(Bytes[0x06_u8, 0x01_u8, 0x2a_u8]).read_object_identifier.encoded.should eq(Bytes[0x2a_u8])

    # One step below: 0 content bytes -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "an OBJECT IDENTIFIER has no contents (at byte 0)") do
      DER::Reader.new(Bytes[0x06_u8, 0x00_u8]).read_object_identifier
    end

    # Largest valid arc: 9 base-128 groups (63 bits).
    nine_groups = Bytes[0x06_u8, 0x0a_u8, 0x2a_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0xff_u8, 0x7f_u8]
    DER::Reader.new(nine_groups).read_object_identifier.encoded.size.should eq(10)

    # One step above: 10 base-128 groups -> refused.
    ten_groups = Bytes[0x06_u8, 0x0b_u8, 0x2a_u8, 0x81_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x80_u8, 0x00_u8]
    expect_raises(Beryl::Encoding::MalformedEncoding, "an OBJECT IDENTIFIER arc longer than 63 bits (at byte 0)") do
      DER::Reader.new(ten_groups).read_object_identifier
    end

    # Final byte with continuation bit set -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "an OBJECT IDENTIFIER ends inside an arc (at byte 0)") do
      DER::Reader.new(Bytes[0x06_u8, 0x02_u8, 0x2a_u8, 0x81_u8]).read_object_identifier
    end
  end

  it "enforces BIT STRING unused-bit count of 0 to 7, zero unused bits, and empty rules (CERT-9)" do
    # Smallest valid unused count: 0.
    zero_unused = DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x00_u8, 0xff_u8]).read_bit_string
    zero_unused.unused_bit_count.should eq(0)
    zero_unused.bytes.should eq(Bytes[0xff_u8])

    # Largest valid unused count: 7 (low 7 bits zero -> 0x80).
    seven_unused = DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x07_u8, 0x80_u8]).read_bit_string
    seven_unused.unused_bit_count.should eq(7)
    seven_unused.bytes.should eq(Bytes[0x80_u8])

    # One step above: 8 unused bits -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a BIT STRING with more than 7 unused bits (at byte 0)") do
      DER::Reader.new(Bytes[0x03_u8, 0x02_u8, 0x08_u8, 0x00_u8]).read_bit_string
    end

    # Empty BIT STRING with 0 unused bits -> accepted; with 1 unused bit -> refused.
    empty_bit_string = DER::Reader.new(Bytes[0x03_u8, 0x01_u8, 0x00_u8]).read_bit_string
    empty_bit_string.bytes.should be_empty
    empty_bit_string.unused_bit_count.should eq(0)

    expect_raises(Beryl::Encoding::MalformedEncoding, "an empty BIT STRING with unused bits (at byte 0)") do
      DER::Reader.new(Bytes[0x03_u8, 0x01_u8, 0x01_u8]).read_bit_string
    end

    # No contents at all (0 bytes) -> refused.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a BIT STRING has no contents (at byte 0)") do
      DER::Reader.new(Bytes[0x03_u8, 0x00_u8]).read_bit_string
    end
  end

  it "enforces the UTCTime two-digit year pivot at 49 / 50 (CERT-10)" do
    DER::Reader.new(encode_der_time(0x17_u8, "000101000000Z")).read_time.should eq(Time.utc(2000, 1, 1, 0, 0, 0))
    DER::Reader.new(encode_der_time(0x17_u8, "491231235959Z")).read_time.should eq(Time.utc(2049, 12, 31, 23, 59, 59))
    DER::Reader.new(encode_der_time(0x17_u8, "500101000000Z")).read_time.should eq(Time.utc(1950, 1, 1, 0, 0, 0))
    DER::Reader.new(encode_der_time(0x17_u8, "991231235959Z")).read_time.should eq(Time.utc(1999, 12, 31, 23, 59, 59))
  end

  it "enforces UTCTime and GeneralizedTime field ranges, lengths and digit checks (CERT-11)" do
    # Valid field edges: month 01 & 12, day 01 & 31, hour 00 & 23, minute 00 & 59, second 00 & 59.
    DER::Reader.new(encode_der_time(0x17_u8, "260101000000Z")).read_time.should eq(Time.utc(2026, 1, 1, 0, 0, 0))
    DER::Reader.new(encode_der_time(0x17_u8, "261231235959Z")).read_time.should eq(Time.utc(2026, 12, 31, 23, 59, 59))
    DER::Reader.new(encode_der_time(0x18_u8, "20260101000000Z")).read_time.should eq(Time.utc(2026, 1, 1, 0, 0, 0))
    DER::Reader.new(encode_der_time(0x18_u8, "20261231235959Z")).read_time.should eq(Time.utc(2026, 12, 31, 23, 59, 59))

    # Out-of-range fields: month 00/13, day 00/32, hour 24, minute 60, second 60, year 0000.
    {"260001000000Z", "261301000000Z", "260100000000Z", "260132000000Z", "260101240000Z", "260101006000Z", "260101000060Z"}.each do |bad_utc|
      expect_raises(Beryl::Encoding::MalformedEncoding, "a time field is out of range (at byte 0)") do
        DER::Reader.new(encode_der_time(0x17_u8, bad_utc)).read_time
      end
    end

    expect_raises(Beryl::Encoding::MalformedEncoding, "a time field is out of range (at byte 0)") do
      DER::Reader.new(encode_der_time(0x18_u8, "00000101000000Z")).read_time
    end

    # Wrong lengths (12 / 14 chars for UTCTime; 14 / 16 chars & fractional seconds for GeneralizedTime).
    {"26010100000Z", "2601010000000Z", "260101000000X"}.each do |bad_utc_shape|
      expect_raises(Beryl::Encoding::MalformedEncoding, "a UTCTime is YYMMDDHHMMSSZ (at byte 0)") do
        DER::Reader.new(encode_der_time(0x17_u8, bad_utc_shape)).read_time
      end
    end

    {"2026010100000Z", "202601010000000Z", "20260101000000.0Z"}.each do |bad_gen_shape|
      expect_raises(Beryl::Encoding::MalformedEncoding, "a GeneralizedTime is YYYYMMDDHHMMSSZ (at byte 0)") do
        DER::Reader.new(encode_der_time(0x18_u8, bad_gen_shape)).read_time
      end
    end

    # Non-digit character in a digit position.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a time has a character that is not a digit (at byte 0)") do
      DER::Reader.new(encode_der_time(0x17_u8, "260a01000000Z")).read_time
    end
  end

  it "enforces the PEM 4 MiB text size limit (CERT-12)" do
    PEM::LARGEST_TEXT_BYTESIZE.should eq(4 * 1024 * 1024)

    # Smallest valid: empty text returns no blocks.
    PEM.decode_blocks("").should be_empty

    # Largest valid: exactly 4,194,304 bytes (a valid block preceded by a padding line).
    block = PEM.encode(Bytes[1_u8, 2_u8, 3_u8], label: "CERTIFICATE")
    exact_limit = (" " * (PEM::LARGEST_TEXT_BYTESIZE - block.bytesize - 1)) + "\n" + block
    exact_limit.bytesize.should eq(PEM::LARGEST_TEXT_BYTESIZE)
    decoded = PEM.decode_blocks(exact_limit)
    decoded.size.should eq(1)
    decoded.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])

    # One step above: 4,194,305 bytes raises LimitExceeded.
    over_limit = " " + exact_limit
    over_limit.bytesize.should eq(PEM::LARGEST_TEXT_BYTESIZE + 1)
    expect_raises(Beryl::Encoding::LimitExceeded, "the PEM text has 4194305 bytes; the limit is 4194304") do
      PEM.decode_blocks(over_limit)
    end
  end

  it "enforces PEM encapsulation boundary form and allowed label characters (CERT-13)" do
    # Valid labels using letters, digits, space, hyphen and '#'.
    {"X509 CRL", "RSA PRIVATE KEY", "PKCS#8-KEY 1", ""}.each do |label|
      pem = "-----BEGIN #{label}-----\nAQID\n-----END #{label}-----\n"
      blocks = PEM.decode_blocks(pem)
      blocks.size.should eq(1)
      blocks.first.label.should eq(label)
      blocks.first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
    end

    # Disallowed characters ('_', '.', '@') -> MalformedEncoding.
    {"BAD_LABEL", "BAD.LABEL", "BAD@LABEL"}.each do |bad_label|
      pem = "-----BEGIN #{bad_label}-----\nAQID\n-----END #{bad_label}-----\n"
      expect_raises(Beryl::Encoding::MalformedEncoding, "a label with characters RFC 7468 does not allow (line 1) (at byte 0)") do
        PEM.decode_blocks(pem)
      end
    end

    # Boundary line not ending in five hyphens -> MalformedEncoding.
    expect_raises(Beryl::Encoding::MalformedEncoding, "a malformed encapsulation boundary (line 1) (at byte 0)") do
      PEM.decode_blocks("-----BEGIN CERTIFICATE----\nAQID\n-----END CERTIFICATE-----\n")
    end
  end

  it "enforces strict PEM base64 group padding and canonical form (CERT-14)" do
    # Valid: no padding (AQID -> 3 bytes), 1 '=' (AQI= -> 2 bytes), 2 '=' (AQ== -> 1 byte).
    PEM.decode_blocks("-----BEGIN T-----\nAQID\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8, 3_u8])
    PEM.decode_blocks("-----BEGIN T-----\nAQI=\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8, 2_u8])
    PEM.decode_blocks("-----BEGIN T-----\nAQ==\n-----END T-----\n").first.bytes.should eq(Bytes[1_u8])

    # Not padded to whole 4-char groups (3 chars) or 3 '=' padding chars -> refused.
    {"AQ=", "A===", "A=AA"}.each do |bad_padding|
      expect_raises(Beryl::Encoding::MalformedEncoding, "a block's base64 is not padded to whole groups (before line 3) (at byte 0)") do
        PEM.decode_blocks("-----BEGIN T-----\n#{bad_padding}\n-----END T-----\n")
      end
    end

    # Non-canonical base64 (non-zero padding bits: AR== decodes to 0x01 whose canonical encoding is AQ==).
    expect_raises(Beryl::Encoding::MalformedEncoding, "a block's base64 is not in its canonical form (before line 3) (at byte 0)") do
      PEM.decode_blocks("-----BEGIN T-----\nAR==\n-----END T-----\n")
    end
    expect_raises(Beryl::Encoding::MalformedEncoding, "a block's base64 is not in its canonical form (before line 3) (at byte 0)") do
      PEM.decode_blocks("-----BEGIN T-----\nAQJ=\n-----END T-----\n")
    end
  end
end
