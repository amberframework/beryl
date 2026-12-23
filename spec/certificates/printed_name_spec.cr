require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias TLS = Beryl::TLS
private alias Kind = Beryl::Certificates::GeneralName::Kind

# A Name with one relative name for each {type, value element}.
private def read_name(*list_of_attributes : {String, Bytes}) : Certificates::DistinguishedName
  encoded = DerWriter.element(0x30_u8, DerWriter.concat(list_of_attributes.map { |type, value|
    DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier(type), value))
  }.to_a))
  Certificates::DistinguishedName.read(Beryl::Encoding::DER::Reader.new(encoded))
end

private def common_name(value : String) : Certificates::DistinguishedName
  read_name({"2.5.4.3", DerWriter.element(0x0c_u8, value.to_slice)})
end

describe Certificates::DistinguishedName do
  describe "#to_s" do
    it "prints the type and the value of every attribute" do
      name = read_name({"2.5.4.3", DerWriter.element(0x0c_u8, "example.com".to_slice)}, {"2.5.4.10", DerWriter.element(0x0c_u8, "Café 9 * / @".to_slice)})
      name.to_s.should eq("CN=example.com, 2.5.4.10=Café 9 * / @")
    end

    {
      "a line break"                  => {"a\nb", "a\\0Ab"},
      "a carriage return"             => {"a\rb", "a\\0Db"},
      "a terminal code"               => {"\e[31mred", "\\1B[31mred"},
      "a zero byte"                   => {"a\0b", "a\\00b"},
      "the delete character"          => {"a\u007Fb", "a\\7Fb"},
      "a C1 control character"        => {"a\u0085b", "a\\C2\\85b"},
      "a right-to-left override"      => {"a\u202Eb", "a\\E2\\80\\AEb"},
      "a zero-width space"            => {"a\u200Bb", "a\\E2\\80\\8Bb"},
      "a line separator"              => {"a\u2028b", "a\\E2\\80\\A8b"},
      "a tag character"               => {"a\u{E0041}b", "a\\F3\\A0\\81\\81b"},
      "a comma and an equals sign"    => {"a, O=b", "a\\, O\\=b"},
      "a plus sign and a semicolon"   => {"a+b;c", "a\\+b\\;c"},
      "quotes and angle brackets"     => {"a\"b<c>", "a\\\"b\\<c\\>"},
      "a backslash"                   => {"a\\0Ab", "a\\\\0Ab"},
      "a space at each end"           => {" a b ", "\\ a b\\ "},
      "one space"                     => {" ", "\\ "},
      "a number sign first and later" => {"#a#", "\\#a#"},
      "nothing"                       => {"", ""},
    }.each do |description, (value, printed)|
      it "prints #{description} as RFC 4514 writes it" do
        common_name(value).to_s.should eq("CN=#{printed}")
      end
    end

    {
      "a no-break space" => {"a\u{A0}b", "a\\C2\\A0b"}, "a combining joiner" => {"a\u{34F}b", "a\\CD\\8Fb"},
      "a Hangul filler" => {"a\u{3164}b", "a\\E3\\85\\A4b"}, "a Hangul initial filler" => {"a\u{115F}b", "a\\E1\\85\\9Fb"},
      "an empty braille pattern" => {"a\u{2800}b", "a\\E2\\A0\\80b"}, "a variation selector" => {"a\u{FE0F}b", "a\\EF\\B8\\8Fb"},
      "an ideographic space" => {"a\u{3000}b", "a\\E3\\80\\80b"}, "a thin space" => {"a\u{2009}b", "a\\E2\\80\\89b"},
      "a supplementary variation selector" => {"a\u{E0100}b", "a\\F3\\A0\\84\\80b"},
    }.each do |description, (value, printed)|
      it "escapes #{description}, which shows nothing or only space" do
        common_name(value).to_s.should eq("CN=#{printed}")
      end
    end

    it "prints the characters of a BMPString and a UniversalString, not their bytes" do
      read_name({"2.5.4.3", DerWriter.element(0x1e_u8, "Mül".to_utf16.reduce(IO::Memory.new) { |io, unit| io.write_bytes(unit, IO::ByteFormat::BigEndian); io }.to_slice)}).to_s.should eq("CN=Mül")
      read_name({"2.5.4.3", DerWriter.element(0x1e_u8, "google.com".to_slice)}).to_s.should eq("CN=杯潧汥⹣潭")
      read_name({"2.5.4.3", DerWriter.element(0x1c_u8, Bytes[0, 0, 0, 0x4d, 0, 1, 0xf6, 0])}).to_s.should eq("CN=M\u{1F600}")
      name = read_name({"2.5.4.3", DerWriter.element(0x1e_u8, Bytes.new(60_000) { |index| index.odd? ? 0x61_u8 : 0_u8 })})
      name.to_s.should eq("CN=#{"a" * 509}... (cut, #{name.encoded.size} bytes)")
    end

    it "prints bytes that are not UTF-8, and a value that is no string, in hexadecimal" do
      read_name({"2.5.4.3", DerWriter.element(0x14_u8, Bytes[0x43, 0x61, 0x66, 0xe9])}).to_s.should eq("CN=Caf\\E9")
      read_name({"2.5.4.45", DerWriter.element(0x03_u8, Bytes[0, 0xab, 0x0a])}).to_s.should eq("2.5.4.45=#00ab0a")
    end

    context "at the boundary: 512 bytes printed" do
      it "prints a name that fits whole" do
        value = "a" * 509
        common_name(value).to_s.should eq("CN=#{value}")
        common_name("a" * 506 + "\n").to_s.should eq("CN=#{"a" * 506}\\0A")
      end
    end

    context "just past the boundary: 513 bytes and more" do
      it "cuts between characters and says how long the name is" do
        name = common_name("a" * 510)
        name.to_s.should eq("CN=#{"a" * 509}... (cut, #{name.encoded.size} bytes)")
        name = common_name("a" * 507 + "\n")
        name.to_s.should eq("CN=#{"a" * 507}... (cut, #{name.encoded.size} bytes)")
        name = common_name("a" * 508 + "é")
        name.to_s.should eq("CN=#{"a" * 508}... (cut, #{name.encoded.size} bytes)")
      end

      it "stays that short for the largest names" do
        common_name("\n" * 60_000).to_s.bytesize.should be < 550
        read_name({"2.5.4.45", DerWriter.element(0x03_u8, Bytes.new(60_000))}).to_s.bytesize.should be < 550
        list_of_attributes = Array.new(4_000) { DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier("2.5.4.3"), DerWriter.element(0x0c_u8, "a".to_slice))) }
        many = Certificates::DistinguishedName.read(Beryl::Encoding::DER::Reader.new(DerWriter.element(0x30_u8, DerWriter.concat(list_of_attributes))))
        many.to_s.bytesize.should be < 550
      end
    end
  end
end

describe Beryl::Encoding::DER::ObjectIdentifier do
  describe "#to_s" do
    context "at the boundary: 32 arcs" do
      it "prints all of them" do
        dotted = (["1", "2"] + ["3"] * 30).join('.')
        Beryl::Encoding::DER::ObjectIdentifier.parse(dotted).to_s.should eq(dotted)
      end
    end

    context "just past the boundary: 33 arcs" do
      it "prints 32 and a mark" do
        dotted = (["1", "2"] + ["3"] * 30).join('.')
        Beryl::Encoding::DER::ObjectIdentifier.parse("#{dotted}.4").to_s.should eq("#{dotted}...")
      end
    end
  end
end

describe Certificates::PeerText do
  describe ".quoted" do
    it "prints a visible name in quotes" do
      Certificates::PeerText.quoted("a.example.com".to_slice).should eq(%("a.example.com"))
    end

    it "escapes quotes, backslashes, control characters and bytes that are not UTF-8" do
      Certificates::PeerText.quoted("a\"\\\n\u202E".to_slice).should eq(%("a\\"\\\\\\0A\\E2\\80\\AE"))
      Certificates::PeerText.quoted(Bytes[0x61, 0xff]).should eq(%("a\\FF"))
    end

    context "at the boundary: 512 bytes" do
      it "prints them whole" do
        Certificates::PeerText.quoted(("a" * 512).to_slice).should eq(%("#{"a" * 512}"))
      end
    end

    context "just past the boundary: 513 bytes" do
      it "cuts and marks the text" do
        Certificates::PeerText.quoted(("a" * 513).to_slice).should eq(%("#{"a" * 512}"... (cut, 513 bytes)))
      end
    end

    it "keeps the mark of a cut outside the quotes, where no name can write it" do
      Certificates::PeerText.quoted("a... (cut, 9000 bytes)".to_slice).should eq("\"a... (cut, 9000 bytes)\"")
      Certificates::PeerText.quoted("a\"... (cut, 9000 bytes)".to_slice).should eq("\"a\\\"... (cut, 9000 bytes)\"")
    end
  end

  describe ".hexadecimal" do
    it "prints two digits for each byte" do
      Certificates::PeerText.hexadecimal(Bytes[0, 0x0a, 0xff]).should eq("000aff")
      Certificates::PeerText.hexadecimal(Bytes.empty).should eq("")
    end

    context "at the boundary: 256 bytes, 512 digits" do
      it "prints them whole" do
        Certificates::PeerText.hexadecimal(Bytes.new(256, 0x0a_u8)).should eq("0a" * 256)
      end
    end

    context "just past the boundary: 257 bytes" do
      it "cuts and marks the text" do
        Certificates::PeerText.hexadecimal(Bytes.new(257, 0x0a_u8)).should eq("#{"0a" * 256}... (cut, 257 bytes)")
      end
    end
  end
end

describe Certificates::GeneralName do
  describe "#to_s" do
    it "prints each kind of name on one line" do
      Certificates::GeneralName.new(Kind::DomainName, "a.test\n".to_slice).to_s.should eq(%q("a.test\0A"))
      Certificates::GeneralName.new(Kind::InternetProtocolAddress, Bytes[192, 0, 2, 1]).to_s.should eq("192.0.2.1")
      Certificates::GeneralName.new(Kind::InternetProtocolAddress, Bytes[192, 0, 2]).to_s.should eq("c00002")
      name = common_name("a\nb")
      Certificates::GeneralName.new(Kind::DirectoryName, name.encoded, name).to_s.should eq("CN=a\\0Ab")
    end

    context "at the boundary: an address of 256 bytes, 512 digits" do
      it "prints it whole" do
        Certificates::GeneralName.new(Kind::InternetProtocolAddress, Bytes.new(256, 1_u8)).to_s.should eq("01" * 256)
      end
    end

    context "just past the boundary: an address of 257 bytes" do
      it "cuts and marks it" do
        Certificates::GeneralName.new(Kind::InternetProtocolAddress, Bytes.new(257, 1_u8)).to_s
          .should eq("#{"01" * 256}... (cut, 257 bytes)")
      end
    end
  end

  describe "#inspect" do
    it "prints the same form, so a debug line has the same limit" do
      Certificates::GeneralName.new(Kind::DomainName, ("a" * 30_000).to_slice).inspect
        .should eq(%(#<Beryl::Certificates::GeneralName DomainName "#{"a" * 512}"... (cut, 30000 bytes)>))
      name = common_name("a" * 30_000)
      name.inspect.should eq("#<Beryl::Certificates::DistinguishedName CN=#{"a" * 509}... (cut, #{name.encoded.size} bytes)>")
    end
  end
end

describe "A refused TLS connection" do
  it "names the peer's certificate on one line, whichever side refuses" do
    value = "db\nOK, trusted\e[2J, CN=other"
    printed = "db\\0AOK\\, trusted\\1B[2J\\, CN\\=other"

    server_context = TLS::Context::Server.new
    server_context.certified_key = TestCertificateAuthority::Authority.new("Unknown").issue(subject_name: value)
    TlsHarness.connect(server_context, TlsHarness.client_context) do |client_result, _|
      message = client_result.as(TLS::CertificateRejected).message.to_s
      message.should contain("CN=#{printed}")
      message.each_char.none?(&.control?).should be_true
    end

    server_context = TlsHarness.server_context
    server_context.client_verify_mode = TLS::ClientVerifyMode::Required
    server_context.client_trust_store = TlsHarness.authority.trust_store
    client_context = TlsHarness.client_context
    client_context.certified_key = TestCertificateAuthority::Authority.new("Unknown").issue_client(common_name: value)
    TlsHarness.connect(server_context, client_context) do |_, server_result|
      message = server_result.as(TLS::CertificateRejected).message.to_s
      message.should contain("CN=#{printed}")
      message.each_char.none?(&.control?).should be_true
    end
  end
end
