require "../../spec_helper"

private SECRET_KEY_BASE = Bytes.new(64) { |index| (index &* 7 &+ 1).to_u8! }
private ROTATION_PERIOD = 24.hours

# A clock the spec moves by hand.
private class HandMovedClock
  property current_time : Time

  def initialize(@current_time : Time = Time.unix(1_765_000_000))
  end

  def move_forward_by(duration : Time::Span) : Nil
    @current_time += duration
  end

  def to_proc : -> Time
    -> { @current_time }
  end
end

private def build_endpoint_secrets(clock : HandMovedClock = HandMovedClock.new, secret_key_base : Bytes = SECRET_KEY_BASE) : Beryl::QUIC::EndpointSecrets
  Beryl::QUIC::EndpointSecrets.new(secret_key_base, token_key_rotation_period: ROTATION_PERIOD, clock: clock.to_proc)
end

private TOKEN_CONTENTS = "retry token: 198.51.100.7:4433, issued at 1765000000, odcid 8394c8f03e515708".to_slice

describe Beryl::QUIC::EndpointSecrets do
  describe ".new" do
    it "refuses a secret_key_base under 32 bytes" do
      expect_raises(ArgumentError, /at least 32 bytes, not 31/) { Beryl::QUIC::EndpointSecrets.new(Bytes.new(31, 1_u8)) }
      Beryl::QUIC::EndpointSecrets.new(Bytes.new(32, 1_u8)).stateless_reset_token(Bytes[1, 2, 3, 4]).size.should eq(16)
    end

    it "refuses a token key rotation period under one second" do
      expect_raises(ArgumentError, /at least one second/) do
        Beryl::QUIC::EndpointSecrets.new(SECRET_KEY_BASE, token_key_rotation_period: 500.milliseconds)
      end
    end
  end

  describe "#seal_token and #open_token" do
    it "opens what it sealed, and lays the token out as format, generation, nonce, ciphertext and tag" do
      clock = HandMovedClock.new
      endpoint_secrets = build_endpoint_secrets(clock)
      token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      token.size.should eq(1 + 4 + 12 + TOKEN_CONTENTS.size + 16)
      token[0].should eq(Beryl::QUIC::EndpointSecrets::TOKEN_FORMAT)
      expected_generation = (clock.current_time.to_unix // ROTATION_PERIOD.total_seconds.to_i64).to_u32
      IO::ByteFormat::BigEndian.decode(UInt32, token[1, 4]).should eq(expected_generation)
      endpoint_secrets.open_token(token).should eq(TOKEN_CONTENTS)
      endpoint_secrets.open_token(endpoint_secrets.seal_token(Bytes.empty)).should eq(Bytes.empty)
    end

    it "draws a fresh nonce for every token, so equal contents seal differently" do
      endpoint_secrets = build_endpoint_secrets
      first_token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      second_token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      first_token.should_not eq(second_token)
      first_token[5, 12].should_not eq(second_token[5, 12])
    end

    it "opens a token sealed by another instance from the same secret, and none from another secret" do
      clock = HandMovedClock.new
      token = build_endpoint_secrets(clock).seal_token(TOKEN_CONTENTS)
      build_endpoint_secrets(clock).open_token(token).should eq(TOKEN_CONTENTS)
      other_secret = SECRET_KEY_BASE.dup
      other_secret[0] ^= 1
      build_endpoint_secrets(clock, other_secret).open_token(token).should be_nil
    end

    it "opens tokens of the previous generation and returns nil for older and later ones" do
      clock = HandMovedClock.new
      endpoint_secrets = build_endpoint_secrets(clock)
      token_from_two_generations_ago = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      clock.move_forward_by(ROTATION_PERIOD)
      token_from_the_previous_generation = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      endpoint_secrets.open_token(token_from_two_generations_ago).should eq(TOKEN_CONTENTS)
      clock.move_forward_by(ROTATION_PERIOD)
      token_from_this_generation = endpoint_secrets.seal_token(TOKEN_CONTENTS)

      endpoint_secrets.open_token(token_from_this_generation).should eq(TOKEN_CONTENTS)
      endpoint_secrets.open_token(token_from_the_previous_generation).should eq(TOKEN_CONTENTS)
      endpoint_secrets.open_token(token_from_two_generations_ago).should be_nil
      # A fresh process (no cached keys) agrees.
      build_endpoint_secrets(clock).open_token(token_from_two_generations_ago).should be_nil
      build_endpoint_secrets(clock).open_token(token_from_the_previous_generation).should eq(TOKEN_CONTENTS)

      # A token from a generation that has not started yet.
      clock.move_forward_by(ROTATION_PERIOD * -2)
      endpoint_secrets.open_token(token_from_this_generation).should be_nil
    end

    it "uses a different key in each generation" do
      clock = HandMovedClock.new
      endpoint_secrets = build_endpoint_secrets(clock)
      token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      # The same ciphertext presented under the next generation number fails
      # authentication: the generation is associated data and picks the key.
      relabeled_token = token.dup
      next_generation = IO::ByteFormat::BigEndian.decode(UInt32, token[1, 4]) + 1
      IO::ByteFormat::BigEndian.encode(next_generation, relabeled_token[1, 4])
      clock.move_forward_by(ROTATION_PERIOD)
      endpoint_secrets.open_token(relabeled_token).should be_nil
      endpoint_secrets.open_token(token).should eq(TOKEN_CONTENTS)
    end

    it "returns nil, without raising, when any bit of the token was flipped" do
      endpoint_secrets = build_endpoint_secrets
      token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      token.size.times do |byte_index|
        8.times do |bit_index|
          tampered_token = token.dup
          tampered_token[byte_index] ^= (1_u8 << bit_index)
          endpoint_secrets.open_token(tampered_token).should be_nil
        end
      end
    end

    it "returns nil for a wrong format byte, a short token and an empty one" do
      endpoint_secrets = build_endpoint_secrets
      token = endpoint_secrets.seal_token(Bytes.empty)
      token.size.should eq(Beryl::QUIC::EndpointSecrets::MINIMUM_TOKEN_BYTESIZE)
      endpoint_secrets.open_token(token).should eq(Bytes.empty)
      (0...token.size).each { |bytesize| endpoint_secrets.open_token(token[0, bytesize]).should be_nil }
      wrong_format_token = token.dup
      wrong_format_token[0] = 0x02_u8
      endpoint_secrets.open_token(wrong_format_token).should be_nil
      endpoint_secrets.open_token(Bytes.new(200, 0_u8)).should be_nil
    end
  end

  describe "#stateless_reset_token" do
    it "is the first 16 bytes of HMAC-SHA256 under a key only the secret gives" do
      endpoint_secrets = build_endpoint_secrets
      connection_id = "8394c8f03e515708".hexbytes
      reset_token = endpoint_secrets.stateless_reset_token(connection_id)
      reset_token.size.should eq(16)
      reset_token.should_not eq(Beryl::Crypto.authenticate(connection_id, key: SECRET_KEY_BASE)[0, 16])
    end

    it "is the same after a restart and across token key rotations" do
      clock = HandMovedClock.new
      connection_id = "f067a5502a4262b5".hexbytes
      endpoint_secrets = build_endpoint_secrets(clock)
      reset_token = endpoint_secrets.stateless_reset_token(connection_id)
      clock.move_forward_by(ROTATION_PERIOD * 5)
      endpoint_secrets.seal_token(TOKEN_CONTENTS)
      endpoint_secrets.stateless_reset_token(connection_id).should eq(reset_token)
      build_endpoint_secrets(HandMovedClock.new(Time.unix(0))).stateless_reset_token(connection_id).should eq(reset_token)
    end

    it "differs per connection ID and per secret" do
      endpoint_secrets = build_endpoint_secrets
      first_reset_token = endpoint_secrets.stateless_reset_token(Bytes[1, 2, 3, 4, 5, 6, 7, 8])
      second_reset_token = endpoint_secrets.stateless_reset_token(Bytes[1, 2, 3, 4, 5, 6, 7, 9])
      first_reset_token.should_not eq(second_reset_token)
      other_secret = SECRET_KEY_BASE.dup
      other_secret[63] ^= 0x80
      build_endpoint_secrets(secret_key_base: other_secret).stateless_reset_token(Bytes[1, 2, 3, 4, 5, 6, 7, 8]).should_not eq(first_reset_token)
    end
  end

  describe "#retry_integrity_tag" do
    it "delegates to Beryl::QUIC.retry_integrity_tag (RFC 9001 Appendix A.4)" do
      retry_packet = "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba".hexbytes
      original_destination_connection_id = "8394c8f03e515708".hexbytes
      tag = build_endpoint_secrets.retry_integrity_tag(original_destination_connection_id, retry_packet[0, retry_packet.size - 16])
      tag.should eq(retry_packet[retry_packet.size - 16, 16])
    end
  end

  describe "#wipe" do
    it "zeroes every key, after which only retry_integrity_tag and wipe work" do
      clock = HandMovedClock.new
      endpoint_secrets = build_endpoint_secrets(clock)
      token = endpoint_secrets.seal_token(TOKEN_CONTENTS)
      clock.move_forward_by(ROTATION_PERIOD)
      endpoint_secrets.seal_token(TOKEN_CONTENTS)
      endpoint_secrets.stateless_reset_token(Bytes[9, 9, 9, 9])

      list_of_held_keys = [
        endpoint_secrets.@pseudorandom_key,
        endpoint_secrets.@reset_key,
      ]
      list_of_token_ciphers = endpoint_secrets.@token_cipher_by_generation.values
      list_of_token_ciphers.size.should eq(2)
      endpoint_secrets.wipe
      endpoint_secrets.wipe

      list_of_held_keys.each { |key| key.all?(&.zero?).should be_true }
      list_of_token_ciphers.each do |token_cipher|
        expect_raises(Beryl::Crypto::KeyWiped) { token_cipher.encrypt(Bytes.empty, nonce: Bytes.new(12)) }
      end
      expect_raises(Beryl::Crypto::KeyWiped) { endpoint_secrets.seal_token(TOKEN_CONTENTS) }
      expect_raises(Beryl::Crypto::KeyWiped) { endpoint_secrets.open_token(token) }
      expect_raises(Beryl::Crypto::KeyWiped) { endpoint_secrets.stateless_reset_token(Bytes[9, 9, 9, 9]) }
      endpoint_secrets.retry_integrity_tag(Bytes[1, 2, 3, 4, 5, 6, 7, 8], Bytes[0xff]).size.should eq(16)
    end

    it "wipes a token key once its generation is older than the previous one" do
      clock = HandMovedClock.new
      endpoint_secrets = build_endpoint_secrets(clock)
      endpoint_secrets.seal_token(TOKEN_CONTENTS)
      first_token_cipher = endpoint_secrets.@token_cipher_by_generation.values.first
      clock.move_forward_by(ROTATION_PERIOD * 2)
      endpoint_secrets.seal_token(TOKEN_CONTENTS)
      endpoint_secrets.@token_cipher_by_generation.size.should eq(1)
      expect_raises(Beryl::Crypto::KeyWiped) { first_token_cipher.encrypt(Bytes.empty, nonce: Bytes.new(12)) }
    end
  end
end
