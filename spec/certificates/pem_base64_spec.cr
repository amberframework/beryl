require "../spec_helper"

describe Beryl::Encoding::PEM do
  describe ".check_base64_size" do
    it "admits the last whole group safe for decoding and canonical re-encoding" do
      Beryl::Encoding::PEM.check_base64_size(715_827_880).should be_nil
    end

    {715_827_881, 715_827_884, Int32::MAX - 3, Int32::MAX}.each do |bytesize|
      it "refuses #{bytesize} bytes before the Base64 allocation" do
        expect_raises(Beryl::Encoding::LimitExceeded, "base64 body exceeds 715827880 bytes") do
          Beryl::Encoding::PEM.check_base64_size(bytesize)
        end
      end
    end
  end

  it "reports misplaced padding as malformed PEM even when the padding crosses a line" do
    {"AA=A", "AA=\r\nA"}.each do |body|
      expect_raises(Beryl::Encoding::MalformedEncoding, "base64") do
        Beryl::Encoding::PEM.decode_blocks("-----BEGIN A-----\n#{body}\n-----END A-----\n")
      end
    end
  end

  it "accepts complete groups and canonical padding split across lines" do
    text = "-----BEGIN A-----\nAQID\n-----END A-----\n" \
           "-----BEGIN A-----\nAQI=\n-----END A-----\n" \
           "-----BEGIN A-----\nA Q=\r\n\t=\n-----END A-----\n"
    Beryl::Encoding::PEM.decode(text, label: "A").should eq([Bytes[1, 2, 3], Bytes[1, 2], Bytes[1]])
  end

  {"unclosed" => "", "mismatched" => "-----END B-----\n"}.each do |description, ending|
    it "keeps the diagnostic bounded for a long #{description} label" do
      text = "-----BEGIN #{"A" * 8192}-----\nAQID\n#{ending}"
      error = expect_raises(Beryl::Encoding::MalformedEncoding) { Beryl::Encoding::PEM.decode_blocks(text) }
      error.to_s.bytesize.should be < 128
    end
  end
end
