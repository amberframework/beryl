require "../../spec_helper"

# Each hash below is its parent with the choice of compression function
# removed: it always runs the portable code. On a processor with the SHA
# instructions the parent runs the assembly, so comparing the two checks one
# against the other inside one program; on any other processor, and under
# `-Dberyl_portable_hashes`, both run the portable code and the comparison
# holds trivially.
private class PortableSHA1 < Beryl::Crypto::Compatibility::SHA1
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

private class PortableSHA224 < Beryl::Crypto::V1::SHA224
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

private class PortableSHA256 < Beryl::Crypto::V1::SHA256
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

private class PortableSHA384 < Beryl::Crypto::V1::SHA384
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

private class PortableSHA512 < Beryl::Crypto::V1::SHA512
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

private class PortableSHA512With256BitDigest < Beryl::Crypto::V1::SHA512_256
  private def compress(list_of_blocks : Bytes) : Nil
    compress_with_portable_code(list_of_blocks)
  end
end

# Feeds *message* to *digest* in pieces cut at random points.
private def update_in_random_pieces(digest : ::Digest, message : Bytes, generator : Random) : Nil
  offset = 0
  while offset < message.size
    piece_bytesize = generator.rand(1..(message.size - offset))
    digest.update(message[offset, piece_bytesize])
    offset += piece_bytesize
  end
end

describe "Beryl hashes on the processor's SHA instructions" do
  it "states which instructions this run uses" do
    STDOUT.puts
    has_sha1 = Beryl::Crypto::ProcessorFeatures::HAS_SHA1_INSTRUCTIONS
    has_sha256 = Beryl::Crypto::ProcessorFeatures::HAS_SHA256_INSTRUCTIONS
    has_sha512 = Beryl::Crypto::ProcessorFeatures::HAS_SHA512_INSTRUCTIONS
    STDOUT.puts "SHA instructions in use: SHA-1 #{has_sha1}, SHA-256 #{has_sha256}, SHA-512 #{has_sha512}; " \
                "SHA-512 compression: #{Beryl::Crypto::V1::SecureHashWith64BitWords.compression_in_use}"
    {% if flag?(:beryl_portable_hashes) %}
      has_sha1.should be_false
      has_sha256.should be_false
      has_sha512.should be_false
    {% elsif flag?(:aarch64) && flag?(:darwin) %}
      has_sha1.should be_true
      has_sha256.should be_true
      has_sha512.should be_true
    {% end %}
    {% if flag?(:beryl_portable_hashes) || flag?(:beryl_without_avx2) || !flag?(:x86_64) %}
      Beryl::Crypto::V1::SecureHashWith64BitWords::HAS_VECTOR_MESSAGE_SCHEDULE.should be_false
    {% end %}
  end

  # The x86-64 SHA-512 assembly crashes on macOS (amberframework/beryl#286),
  # so a macOS x86-64 build hashes SHA-384 and SHA-512 with the portable
  # code whatever the processor has. CI runs this on macos-15-intel.
  {% if flag?(:x86_64) && flag?(:darwin) %}
    it "picks the portable SHA-512 code on macOS x86-64 (#286)" do
      Beryl::Crypto::V1::SecureHashWith64BitWords::HAS_VECTOR_MESSAGE_SCHEDULE.should be_false
      Beryl::Crypto::V1::SecureHashWith64BitWords.compression_in_use.should eq("portable code")
      Beryl::Crypto::V1::SHA512.digest("abc".to_slice).hexstring.should eq(
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a" \
        "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f")
    end
  {% end %}

  # The x86-64 SHA-512 code mixes two blocks per statement and the last one
  # alone, so every count of blocks from 1 to 33, and every length one or
  # two bytes either side of a block boundary, takes a different mix of the
  # two statements and of the padding block.
  {% for pair in [{"SHA-384", "Beryl::Crypto::V1::SHA384", "PortableSHA384"},
                  {"SHA-512", "Beryl::Crypto::V1::SHA512", "PortableSHA512"},
                  {"SHA-512/256", "Beryl::Crypto::V1::SHA512_256", "PortableSHA512With256BitDigest"}] %}
    it "gives {{ pair[0].id }} the digest of the portable code at every length around the block multiples up to 33 blocks" do
      generator = Random.new(20_261_126)
      (1..33).each do |block_count|
        (-2..2).each do |offset|
          message = generator.random_bytes(block_count * 128 + offset)
          {{ pair[1].id }}.digest(message).should eq({{ pair[2].id }}.new.update(message).final)
        end
      end
    end

    it "gives {{ pair[0].id }} the digest of the portable code when whole runs of blocks go to one update" do
      generator = Random.new(20_261_127)
      message = generator.random_bytes(40 * 128 + 3)
      (0..40).each do |block_count|
        chosen_hash = {{ pair[1].id }}.new
        portable_hash = {{ pair[2].id }}.new
        chosen_hash.update(message[0, 3])
        portable_hash.update(message[0, 3])
        chosen_hash.update(message[3, block_count * 128])
        portable_hash.update(message[3, block_count * 128])
        chosen_hash.final.should eq(portable_hash.final)
      end
    end
  {% end %}

  {% for pair in [{"SHA-1", "Beryl::Crypto::Compatibility::SHA1", "PortableSHA1"},
                  {"SHA-224", "Beryl::Crypto::V1::SHA224", "PortableSHA224"},
                  {"SHA-256", "Beryl::Crypto::V1::SHA256", "PortableSHA256"},
                  {"SHA-384", "Beryl::Crypto::V1::SHA384", "PortableSHA384"},
                  {"SHA-512", "Beryl::Crypto::V1::SHA512", "PortableSHA512"},
                  {"SHA-512/256", "Beryl::Crypto::V1::SHA512_256", "PortableSHA512With256BitDigest"}] %}
    it "gives {{ pair[0].id }} the digest of the portable code at every length from 0 to 1,100 bytes" do
      generator = Random.new(20_261_122)
      1_101.times do |message_bytesize|
        message = generator.random_bytes(message_bytesize)
        {{ pair[1].id }}.digest(message).should eq({{ pair[2].id }}.new.update(message).final)
      end
    end

    it "gives {{ pair[0].id }} the digest of the portable code on long messages fed in pieces" do
      generator = Random.new(20_261_123)
      40.times do
        message = generator.random_bytes(generator.rand(0..200_000))
        chosen_hash = {{ pair[1].id }}.new
        portable_hash = {{ pair[2].id }}.new
        update_in_random_pieces(chosen_hash, message, generator)
        update_in_random_pieces(portable_hash, message, generator)
        chosen_hash.final.should eq(portable_hash.final)
      end
    end
  {% end %}
end
