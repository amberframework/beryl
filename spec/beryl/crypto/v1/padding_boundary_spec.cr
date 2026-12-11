require "../../../spec_helper"

# The message lengths where a hash's padding changes shape: one byte under
# the block (or the SHA-3 rate), the block itself, and one byte over. SHA3
# pads with at least one byte, so a message of rate − 1 bytes ends in one
# block and a message of exactly the rate takes a second one. SHA-512/224
# needs 17 bytes after the message (the 0x80 byte and the 128-bit length),
# so 111 bytes fit one block and 112 spill into a second; 127, 128 and 129
# bytes sit around the block size itself.
#
# Each message is bytes 0, 1, 2, … taken modulo 251. The expected digests
# were computed with OpenSSL 4.1.1 (`openssl dgst -sha3-224`, `-sha3-384`
# and `-sha512-224`), a separate implementation; the CAVP vectors pin the
# same functions at other lengths.
#
# {standard name, class, block or rate in bytes, message bytesize, digest}
LIST_OF_PADDING_BOUNDARY_DIGESTS = [
  {"SHA3-224", Beryl::Crypto::V1::SHA3_224, 144, 143, "64d0e8a1be3cf30ef6727b30a6e428f7f068d44634c943d277ad8e7f"},
  {"SHA3-224", Beryl::Crypto::V1::SHA3_224, 144, 144, "5be75e6a08f19913a1d8036c056cc4556b98dc90aeca3f2a0664dedc"},
  {"SHA3-224", Beryl::Crypto::V1::SHA3_224, 144, 145, "90b861ac1b1598459ad8337afa9933ce2f1a6f972c57daf8fc2737e4"},
  {"SHA3-384", Beryl::Crypto::V1::SHA3_384, 104, 103, "1f91ee551ad18f268876d1fc262f137fe196580216c5193819a95ec5222537d2a658dd129c3d8080e65ec7460f1f4704"},
  {"SHA3-384", Beryl::Crypto::V1::SHA3_384, 104, 104, "5b8d0d5cf8b41be507be8fcbfcbdbac3a28eb368d430fed6780aaa78a93a8da4a6c50485949ca344f228be91a96005a3"},
  {"SHA3-384", Beryl::Crypto::V1::SHA3_384, 104, 105, "4a2f0a8f2f1f4cc4605cc2537e0be28cf8b465c30f0a54b494a7128ec54ee4e85706b5e47a5697344d15cbf85680cd40"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 111, "f8810ee322210d0f4cbd7a4e92e7d7e72b63d2777dcb531e13ddd690"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 112, "8099918892ebbd31215c9bb5e4e53c0b52927b000ced0720d2c65a22"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 113, "8aa886cfb7357d802e9043498bb9ca36c80a79dcbfe06c9324f8c027"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 127, "29d2c4166a36e07b2dcd3a7c988dcb14776dc187040f6a733162efb7"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 128, "49a64b72a88a3c93432b6e4c59a1b4908403f70e46e13bf7494fbe88"},
  {"SHA-512/224", Beryl::Crypto::V1::SHA512_224, 128, 129, "aa05964c59a40bb5140f3f1b9ca03c3eee0a1044bbd3fe84e5936877"},
]

private def message_of_every_byte_value(bytesize : Int32) : Bytes
  Bytes.new(bytesize) { |index| (index % 251).to_u8 }
end

describe "Hash padding at the block and rate boundaries" do
  {% for row in LIST_OF_PADDING_BOUNDARY_DIGESTS %}
    {% standard_name, hash_class, block_bytesize, message_bytesize, expected_digest = row %}
    it "{{ standard_name.id }} hashes a {{ message_bytesize }}-byte message, whole and split at every byte" do
      {{ hash_class }}.new.block_size.should eq({{ block_bytesize }})
      message = message_of_every_byte_value({{ message_bytesize }})
      expected_digest = {{ expected_digest }}
      {{ hash_class }}.new.update(message).final.hexstring.should eq(expected_digest)

      (0..message.size).each do |split|
        hash = {{ hash_class }}.new
        hash.update(message[0, split])
        hash.update(message[split, message.size - split])
        hash.final.hexstring.should eq(expected_digest)
      end
    end
  {% end %}

  it "reports the digest sizes of SHA3-224, SHA3-384 and SHA-512/224" do
    Beryl::Crypto::V1::SHA3_224.new.digest_size.should eq(28)
    Beryl::Crypto::V1::SHA3_384.new.digest_size.should eq(48)
    Beryl::Crypto::V1::SHA512_224.new.digest_size.should eq(28)
  end

  it "raises OutputSizeMismatch for a SHA3-224, SHA3-384 or SHA-512/224 buffer one byte short or one byte long" do
    {Beryl::Crypto::V1::SHA3_224.new, Beryl::Crypto::V1::SHA3_384.new, Beryl::Crypto::V1::SHA512_224.new}.each do |hash|
      {hash.digest_size - 1, hash.digest_size + 1}.each do |buffer_bytesize|
        hash.reset
        expect_raises(Beryl::Crypto::OutputSizeMismatch, "the digest is #{hash.digest_size} bytes") do
          hash.update("abc").final(Bytes.new(buffer_bytesize))
        end
      end
    end
  end
end
