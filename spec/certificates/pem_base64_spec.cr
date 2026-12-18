require "../spec_helper"

private alias PEM = Beryl::Encoding::PEM

# A one-block PEM text labeled A around *body*.
private def block_around(body : String) : String
  "-----BEGIN A-----\n#{body}\n-----END A-----\n"
end

describe Beryl::Encoding::PrivacyEnhancedMail do
  describe ".check_base64_size" do
    it "admits an ordinary body and states the cap" do
      PEM::LARGEST_BASE64_BYTESIZE.should eq(715_827_880_u32)
      PEM.check_base64_size(1_024_u32).should be_nil
    end

    # UInt32 has no value below 0, so 0 is both the smallest value and the
    # edge on that side.
    context "at the boundary: 0, one quartet, and LARGEST_BASE64_BYTESIZE" do
      {0_u32, 4_u32, 715_827_880_u32}.each do |bytesize|
        it "admits #{bytesize} bytes" do
          PEM.check_base64_size(bytesize).should be_nil
        end
      end
    end

    context "just past the boundary: LARGEST_BASE64_BYTESIZE + 1 through UInt32::MAX" do
      {715_827_881_u32, 715_827_884_u32, Int32::MAX.to_u32, UInt32::MAX}.each do |bytesize|
        it "refuses #{bytesize} bytes before the Base64 allocation" do
          expect_raises(Beryl::Encoding::LimitExceeded, "a base64 body exceeds 715827880 bytes") do
            PEM.check_base64_size(bytesize)
          end
        end
      end
    end
  end

  describe ".decode_blocks" do
    it "decodes complete groups and canonical padding split across lines" do
      text = block_around("AQID") + block_around("AQI=") + block_around("A Q=\r\n\t=")
      PEM.decode(text, label: "A").should eq([Bytes[1, 2, 3], Bytes[1, 2], Bytes[1]])
    end

    context "at the boundary: the shortest body and a text exactly at its limit" do
      it "decodes an empty and a blank body to no bytes, as PEM.encode(Bytes.empty) writes them (CERT-14)" do
        {"", " \t"}.each do |body|
          PEM.decode_blocks(block_around(body)).should eq([PEM::Block.new("A", Bytes.empty)])
        end
        empty_block = PEM.encode(Bytes.empty, label: "A")
        PEM.decode(empty_block, label: "A").should eq([Bytes.empty])
      end

      it "decodes one quartet with two padding characters to one byte" do
        PEM.decode_blocks(block_around("AA==")).should eq([PEM::Block.new("A", Bytes[0])])
      end

      it "decodes a text whose size equals largest_text_bytesize" do
        text = block_around("AQID")
        PEM.decode_blocks(text, largest_text_bytesize: text.bytesize).should eq([PEM::Block.new("A", Bytes[1, 2, 3])])
      end
    end

    context "just past the boundary: non-ASCII, misplaced padding, oversized and unterminated input" do
      it "refuses a non-ASCII byte in a body" do
        expect_raises(Beryl::Encoding::MalformedEncoding, "a block holds a non-ASCII base64 byte (before line 3)") do
          PEM.decode_blocks(block_around("AA\xffA"))
        end
      end

      it "refuses misplaced padding, even when it crosses a line" do
        {"AA=A" => 3, "AA=\r\nA" => 4}.each do |body, line_number|
          expect_raises(Beryl::Encoding::MalformedEncoding, "a block's base64 is not padded to whole groups (before line #{line_number})") do
            PEM.decode_blocks(block_around(body))
          end
        end
      end

      it "refuses a text one byte past largest_text_bytesize" do
        text = block_around("AQID")
        expect_raises(Beryl::Encoding::LimitExceeded, "the PEM text has #{text.bytesize} bytes; the limit is #{text.bytesize - 1}") do
          PEM.decode_blocks(text, largest_text_bytesize: text.bytesize - 1)
        end
      end

      it "refuses an unclosed block and a mismatched END label without echoing a long label" do
        long_label = "A" * 8192
        error = expect_raises(Beryl::Encoding::MalformedEncoding, "a PEM block is never closed") do
          PEM.decode_blocks("-----BEGIN #{long_label}-----\nAQID\n")
        end
        error.to_s.bytesize.should be < 128
        error = expect_raises(Beryl::Encoding::MalformedEncoding, "the END label differs from the BEGIN label (line 3)") do
          PEM.decode_blocks("-----BEGIN #{long_label}-----\nAQID\n-----END B-----\n")
        end
        error.to_s.bytesize.should be < 128
      end
    end
  end
end
