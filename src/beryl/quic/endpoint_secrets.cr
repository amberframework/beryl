require "random/secure"
require "../crypto"
require "./retry_integrity_tag"

module Beryl::QUIC
  # The keys a QUIC server endpoint holds beside its connections, all
  # derived from one application secret: the Retry Integrity Tag (RFC 9001
  # §5.8), address-validation tokens (RFC 9000 §8.1.3, §8.1.4) and stateless
  # reset tokens (RFC 9000 §10.3).
  #
  # ```
  # endpoint_secrets = Beryl::QUIC::EndpointSecrets.new(secret_key_base)
  # token = endpoint_secrets.seal_token(token_contents)
  # endpoint_secrets.open_token(token)                          # => token_contents, or nil
  # endpoint_secrets.stateless_reset_token(local_connection_id) # => 16 bytes
  # ```
  #
  # Every key comes from *secret_key_base* through HKDF-SHA256 under its own
  # label, so every process started from the same secret derives the same
  # keys: a token sealed by one server opens on another, and a stateless
  # reset token stays the same after a restart (RFC 9000 §10.3.2).
  #
  # The token key rotates. Its generation is the clock's Unix time divided by
  # *token_key_rotation_period*; `seal_token` uses the current generation and
  # `open_token` accepts the current and the previous one. The reset key never
  # rotates. The token contents (type, client address, issue time, original
  # Destination Connection ID) are the transport's to encode and check; here
  # they are opaque bytes.
  #
  # One instance may serve many fibers: the token keys it caches are guarded
  # by a mutex.
  class EndpointSecrets
    # The shortest *secret_key_base* accepted, in bytes.
    MINIMUM_SECRET_KEY_BASE_BYTESIZE = 32
    # The first byte of every token this version seals.
    TOKEN_FORMAT = 0x01_u8
    # A token's format byte and generation, sent in the clear and
    # authenticated as associated data.
    TOKEN_HEADER_BYTESIZE = 1 + 4
    TOKEN_NONCE_BYTESIZE  = Crypto::V1::AESGCM::NONCE_BYTESIZE
    TOKEN_TAG_BYTESIZE    = 16
    # The shortest token `open_token` considers: an empty plaintext.
    MINIMUM_TOKEN_BYTESIZE = TOKEN_HEADER_BYTESIZE + TOKEN_NONCE_BYTESIZE + TOKEN_TAG_BYTESIZE
    # A stateless reset token's size (RFC 9000 §10.3).
    STATELESS_RESET_TOKEN_BYTESIZE = 16

    private KEY_DERIVATION_SALT      = "beryl quic endpoint secrets v1"
    private RESET_KEY_LABEL          = "quic stateless reset key"
    private TOKEN_KEY_LABEL          = "quic address validation token key "
    private DERIVED_KEY_BYTESIZE     = 32
    private LARGEST_TOKEN_GENERATION = UInt32::MAX.to_i64

    getter token_key_rotation_period : Time::Span

    @clock : -> Time
    # HKDF's pseudorandom key from the secret; every other key is expanded
    # from it, so the secret itself is never kept.
    @pseudorandom_key : Bytes
    @reset_key : Bytes
    # The token keys of the current and the previous generation, derived on
    # first use; a generation older than the previous one is wiped.
    @token_cipher_by_generation = {} of UInt32 => Crypto::V1::AESGCM
    @token_cipher_mutex = Mutex.new
    @is_wiped = false

    # Derives the endpoint's keys from *secret_key_base*, at least 32 bytes
    # (an `ArgumentError` otherwise); the secret is not kept. *clock* tells
    # the time that picks the token key generation.
    def initialize(secret_key_base : Bytes, *, @token_key_rotation_period : Time::Span = 24.hours, @clock : -> Time = -> { Time.utc })
      if secret_key_base.size < MINIMUM_SECRET_KEY_BASE_BYTESIZE
        raise ArgumentError.new("a QUIC secret_key_base is at least #{MINIMUM_SECRET_KEY_BASE_BYTESIZE} bytes, not #{secret_key_base.size}")
      end
      if @token_key_rotation_period < 1.second
        raise ArgumentError.new("a token key rotation period is at least one second, not #{@token_key_rotation_period}")
      end
      @pseudorandom_key = Crypto::V1::HKDF(Crypto::V1::SHA256).extract(secret_key_base, salt: KEY_DERIVATION_SALT)
      @reset_key = Crypto::V1::HKDF(Crypto::V1::SHA256).expand(@pseudorandom_key, info: RESET_KEY_LABEL, bytesize: DERIVED_KEY_BYTESIZE)
    end

    # Returns the Retry Integrity Tag of a Retry packet; see
    # `Beryl::QUIC.retry_integrity_tag`.
    def retry_integrity_tag(original_destination_connection_id : Bytes, retry_packet_without_tag : Bytes) : Bytes
      QUIC.retry_integrity_tag(original_destination_connection_id, retry_packet_without_tag)
    end

    # Returns an address-validation token carrying *plaintext*, opaque to the
    # client: the format byte, the current generation (4 bytes, big-endian),
    # a fresh random 12-byte nonce, then the AES-256-GCM ciphertext and tag,
    # with the format byte and generation as associated data.
    def seal_token(plaintext : Bytes) : Bytes
      generation = current_token_generation
      token = Bytes.new(MINIMUM_TOKEN_BYTESIZE + plaintext.size)
      token[0] = TOKEN_FORMAT
      IO::ByteFormat::BigEndian.encode(generation, token[1, 4])
      nonce = token[TOKEN_HEADER_BYTESIZE, TOKEN_NONCE_BYTESIZE]
      Random::Secure.random_bytes(nonce)
      with_token_cipher(generation, current_generation: generation) do |token_cipher|
        token_cipher.encrypt(plaintext, into: token[TOKEN_HEADER_BYTESIZE + TOKEN_NONCE_BYTESIZE..],
          nonce: nonce, associated_data: token[0, TOKEN_HEADER_BYTESIZE])
      end
      token
    end

    # Returns the plaintext of a token `seal_token` made under the current or
    # the previous generation, or nil for any other token: another format or
    # generation, too short, or failing authentication. Never raises for
    # what a client sends.
    def open_token(token : Bytes) : Bytes?
      ensure_keys_are_not_wiped
      return nil if token.size < MINIMUM_TOKEN_BYTESIZE
      return nil unless token[0] == TOKEN_FORMAT
      token_generation = IO::ByteFormat::BigEndian.decode(UInt32, token[1, 4])
      current_generation = current_token_generation
      is_current_or_previous_generation = token_generation == current_generation ||
                                          (current_generation > 0 && token_generation == current_generation - 1)
      return nil unless is_current_or_previous_generation

      with_token_cipher(token_generation, current_generation: current_generation) do |token_cipher|
        token_cipher.decrypt(token[TOKEN_HEADER_BYTESIZE + TOKEN_NONCE_BYTESIZE..],
          nonce: token[TOKEN_HEADER_BYTESIZE, TOKEN_NONCE_BYTESIZE], associated_data: token[0, TOKEN_HEADER_BYTESIZE])
      end
    end

    # Returns the stateless reset token of *connection_id* (RFC 9000
    # §10.3.2): the first 16 bytes of HMAC-SHA256 under the reset key over
    # the connection ID. It depends on the secret and the connection ID only,
    # so it survives restarts and token key rotations, and nobody without the
    # secret can compute it.
    def stateless_reset_token(connection_id : Bytes) : Bytes
      ensure_keys_are_not_wiped
      full_tag = Crypto::V1::HMAC(Crypto::V1::SHA256).authenticate(connection_id, key: @reset_key)
      reset_token = full_tag[0, STATELESS_RESET_TOKEN_BYTESIZE].dup
      Crypto::SecretWiping.wipe(full_tag)
      reset_token
    end

    # Zeroes every key held: the pseudorandom key, the reset key and each
    # cached token key. Afterward every method but `retry_integrity_tag`
    # (whose key is published) and `wipe` raises `Crypto::KeyWiped`.
    def wipe : Nil
      @token_cipher_mutex.synchronize do
        return if @is_wiped
        @is_wiped = true
        Crypto::SecretWiping.wipe(@pseudorandom_key)
        Crypto::SecretWiping.wipe(@reset_key)
        @token_cipher_by_generation.each_value(&.wipe)
        @token_cipher_by_generation.clear
      end
    end

    # The clock's Unix time divided by the rotation period (whole seconds).
    private def current_token_generation : UInt32
      ensure_keys_are_not_wiped
      generation = @clock.call.to_unix // @token_key_rotation_period.total_seconds.to_i64
      unless 0 <= generation <= LARGEST_TOKEN_GENERATION
        raise ArgumentError.new("the clock's time gives token key generation #{generation}, outside 0 to #{LARGEST_TOKEN_GENERATION}")
      end
      generation.to_u32
    end

    # Yields the token cipher of *generation* while holding the lock, so that
    # no other fiber wipes it mid-use; derives it on first use, and wipes the
    # cached generations other than *current_generation* and the one before.
    private def with_token_cipher(generation : UInt32, *, current_generation : UInt32, &)
      @token_cipher_mutex.synchronize do
        ensure_keys_are_not_wiped
        @token_cipher_by_generation.reject! do |cached_generation, cached_cipher|
          is_kept_generation = cached_generation == current_generation || cached_generation.to_i64 == current_generation.to_i64 - 1
          cached_cipher.wipe unless is_kept_generation
          !is_kept_generation
        end
        token_cipher = @token_cipher_by_generation[generation]?
        unless token_cipher
          token_key = derive_token_key(generation)
          token_cipher = Crypto::V1::AESGCM.new(token_key)
          Crypto::SecretWiping.wipe(token_key)
          @token_cipher_by_generation[generation] = token_cipher
        end
        yield token_cipher
      end
    end

    private def derive_token_key(generation : UInt32) : Bytes
      label = Bytes.new(TOKEN_KEY_LABEL.bytesize + 4)
      TOKEN_KEY_LABEL.to_slice.copy_to(label)
      IO::ByteFormat::BigEndian.encode(generation, label[TOKEN_KEY_LABEL.bytesize, 4])
      Crypto::V1::HKDF(Crypto::V1::SHA256).expand(@pseudorandom_key, info: label, bytesize: DERIVED_KEY_BYTESIZE)
    end

    private def ensure_keys_are_not_wiped : Nil
      raise Crypto::KeyWiped.new("these endpoint secrets were wiped") if @is_wiped
    end
  end
end
