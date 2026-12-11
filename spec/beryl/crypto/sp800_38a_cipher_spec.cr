require "../../spec_helper"
require "compress/zlib"

# NIST SP 800-38A Appendix F: the CBC examples F.2.1 to F.2.6 and the CTR
# examples F.5.1 to F.5.6, through the one-shot and the incremental APIs.
#
# The standard prints its examples in a PDF, not a vector file, so they were
# transcribed into `nist-sp/sp800-38a-appendix-f.rsp`. Both files are pinned
# by sha256, and the first example below finds every value of the
# transcription in the text of the pinned PDF.

private alias AESCBC = Beryl::Crypto::Compatibility::AESCBC
private alias AESCTR = Beryl::Crypto::Compatibility::AESCTR

private EXAMPLE_COUNT = 12

private def list_of_examples : Array(CavpResponseFile::Record)
  CavpResponseFile.parse(VectorFile.read("nist-sp/sp800-38a-appendix-f.rsp"))
end

# Returns the text of every Flate-compressed stream of *pdf*, joined: where
# a PDF keeps the text it prints, as drawing operators around strings.
private def text_of_compressed_streams(pdf : Bytes) : String
  stream_keyword = "stream".to_slice
  end_keyword = "endstream".to_slice
  String.build do |text|
    offset = 0
    while start = index_of(pdf, stream_keyword, offset)
      data_start = start + stream_keyword.size
      data_start += 1 if data_start < pdf.size && pdf[data_start] == '\r'.ord
      data_start += 1 if data_start < pdf.size && pdf[data_start] == '\n'.ord
      finish = index_of(pdf, end_keyword, data_start) || break
      begin
        Compress::Zlib::Reader.open(IO::Memory.new(pdf[data_start, finish - data_start])) { |reader| IO.copy(reader, text) }
      rescue Compress::Zlib::Error | Compress::Deflate::Error
        # An image or a font, not compressed text.
      end
      offset = finish + end_keyword.size
    end
  end
end

private def index_of(haystack : Bytes, needle : Bytes, offset : Int32) : Int32?
  (offset..haystack.size - needle.size).each do |index|
    return index if haystack[index, needle.size] == needle
  end
  nil
end

# Each value of an example in the 32-digit pieces the PDF prints it in (a
# 256-bit key takes two lines).
private def printed_pieces(record : CavpResponseFile::Record) : Array(String)
  list_of_values = [record["KEY"], record["PLAINTEXT"], record["CIPHERTEXT"]]
  list_of_values << (record["IV"]? || record["INITIAL_COUNTER_BLOCK"])
  list_of_values.flat_map { |value| value.size == 48 ? [value] : value.scan(/.{32}/).map(&.[0]) }
end

describe "NIST SP 800-38A Appendix F" do
  it "finds every value of the transcription in the pinned PDF" do
    pdf_text = text_of_compressed_streams(VectorFile.read("nist-sp/sp800-38a.pdf").to_slice)
    list_of_examples.size.should eq(EXAMPLE_COUNT)
    list_of_examples.each do |record|
      printed_pieces(record).each do |piece|
        fail "#{record["SECTION"]}: #{piece} is not in nist-sp/sp800-38a.pdf" unless pdf_text.includes?(piece)
      end
    end
  end

  it "encrypts and decrypts every CBC example (F.2.1 to F.2.6), whole and in parts" do
    list_of_cbc_examples = list_of_examples.select { |record| record["MODE"] == "CBC" }
    list_of_cbc_examples.size.should eq(6)
    list_of_cbc_examples.each do |record|
      cipher = AESCBC.new(record["KEY"].hexbytes)
      initialization_vector = record["IV"].hexbytes
      plaintext = record["PLAINTEXT"].hexbytes
      ciphertext = record["CIPHERTEXT"].hexbytes

      # The examples are four whole blocks, without padding.
      cipher.encrypt(plaintext, initialization_vector: initialization_vector, padding: :none).should eq(ciphertext)
      cipher.decrypt(ciphertext, initialization_vector: initialization_vector, padding: :none).should eq(plaintext)
      # With padding, the same four blocks come first and a block of padding follows.
      cipher.encrypt(plaintext, initialization_vector: initialization_vector)[0, 64].should eq(ciphertext)

      (0..64).each do |split|
        encryption = cipher.start_encryption(initialization_vector: initialization_vector, padding: :none)
        encrypted = encryption.update(plaintext[0, split]) + encryption.update(plaintext[split, 64 - split]) + encryption.final
        fail "#{record["SECTION"]}: encrypting in parts split at #{split} gave #{encrypted.hexstring}" unless encrypted == ciphertext

        decryption = cipher.start_decryption(initialization_vector: initialization_vector, padding: :none)
        decrypted = decryption.update(ciphertext[0, split]) + decryption.update(ciphertext[split, 64 - split]) + (decryption.final || Bytes.empty)
        fail "#{record["SECTION"]}: decrypting in parts split at #{split} gave #{decrypted.hexstring}" unless decrypted == plaintext
      end
    end
  end

  it "encrypts and decrypts every CTR example (F.5.1 to F.5.6), whole and in parts" do
    list_of_ctr_examples = list_of_examples.select { |record| record["MODE"] == "CTR" }
    list_of_ctr_examples.size.should eq(6)
    list_of_ctr_examples.each do |record|
      cipher = AESCTR.new(record["KEY"].hexbytes)
      initial_counter_block = record["INITIAL_COUNTER_BLOCK"].hexbytes
      plaintext = record["PLAINTEXT"].hexbytes
      ciphertext = record["CIPHERTEXT"].hexbytes

      cipher.encrypt(plaintext, initial_counter_block: initial_counter_block).should eq(ciphertext)
      cipher.decrypt(ciphertext, initial_counter_block: initial_counter_block).should eq(plaintext)

      (0..64).each do |split|
        encryption = cipher.start_encryption(initial_counter_block: initial_counter_block)
        encrypted = encryption.update(plaintext[0, split]) + encryption.update(plaintext[split, 64 - split]) + encryption.final
        fail "#{record["SECTION"]}: encrypting in parts split at #{split} gave #{encrypted.hexstring}" unless encrypted == ciphertext

        decryption = cipher.start_decryption(initial_counter_block: initial_counter_block)
        decrypted = decryption.update(ciphertext[0, split]) + decryption.update(ciphertext[split, 64 - split]) + decryption.final
        fail "#{record["SECTION"]}: decrypting in parts split at #{split} gave #{decrypted.hexstring}" unless decrypted == plaintext
      end
    end
  end
end
