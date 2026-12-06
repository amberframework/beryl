require "../crypto"
require "../tls/protocol"
require "../tls/key_schedule"
require "./header_protection_key"

module Beryl::QUIC
  # One direction of one encryption level's packet protection (RFC 9001
  # §5): the AEAD keyed from a traffic secret with the labels `quic key`
  # and `quic iv`, and the header protection key from `quic hp`.
  #
  # ```
  # read_protection, write_protection = Beryl::QUIC::PacketProtection.initial_pair_for_server(destination_connection_id)
  # protected_payload = write_protection.seal(packet_number, header, payload)
  # mask = write_protection.header_protection_mask(sample) # 16 bytes of the protected packet, RFC 9001 §5.4.2
  # ```
  #
  # The caller supplies the packet number, so one instance seals and opens
  # packets in any order; a packet number must never be sealed twice.
  # A traffic secret passed in is copied, and stays the caller's to wipe.
  class PacketProtection
    # The QUIC version 1 initial salt (RFC 9001 §5.2).
    INITIAL_SALT = Bytes[
      0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17,
      0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb, 0x7f, 0x0a,
    ]
    # The largest packet number (RFC 9000 §12.3).
    LARGEST_PACKET_NUMBER = (1_u64 << 62) - 1

    getter cipher_suite : TLS::CipherSuite

    @authenticated_encryption : Crypto::V1::AuthenticatedEncryption
    @iv : Bytes
    @traffic_secret : Bytes
    @header_protection_key : HeaderProtectionKey
    # The nonce of the packet being sealed or opened, wiped after each.
    @nonce = Bytes.new(TLS::KeySchedule::IV_BYTESIZE)
    @is_wiped = false

    # Returns the server's Initial protection for a connection whose client
    # sent *client_destination_connection_id* as its Destination Connection
    # ID (the original one, or the one a Retry gave it): `{read, write}`, read
    # under the client's initial secret and write under the server's
    # (§5.2). Initial packets always use AES-128-GCM.
    def self.initial_pair_for_server(client_destination_connection_id : Bytes) : {PacketProtection, PacketProtection}
      hash = TLS::HashAlgorithm::SHA256
      initial_secret = hash.extract(client_destination_connection_id, salt: INITIAL_SALT)
      client_initial_secret = TLS::KeySchedule.expand_label(hash, initial_secret, "client in", Bytes.empty, hash.bytesize)
      server_initial_secret = TLS::KeySchedule.expand_label(hash, initial_secret, "server in", Bytes.empty, hash.bytesize)
      suite = TLS::CipherSuite::TLS_AES_128_GCM_SHA256
      {new(suite, client_initial_secret), new(suite, server_initial_secret)}
    ensure
      initial_secret.try { |secret| Crypto::SecretWiping.wipe(secret) }
      client_initial_secret.try { |secret| Crypto::SecretWiping.wipe(secret) }
      server_initial_secret.try { |secret| Crypto::SecretWiping.wipe(secret) }
    end

    def initialize(@cipher_suite : TLS::CipherSuite, traffic_secret : Bytes)
      @authenticated_encryption, @iv = PacketProtection.derive_packet_key(@cipher_suite, traffic_secret)
      @traffic_secret = traffic_secret.dup
      @header_protection_key = HeaderProtectionKey.new(@cipher_suite, traffic_secret)
    end

    # :nodoc:
    #
    # A later generation (`next_generation`), which shares
    # *header_protection_key* with the ones before it.
    def initialize(@cipher_suite : TLS::CipherSuite, traffic_secret : Bytes, @header_protection_key : HeaderProtectionKey)
      @authenticated_encryption, @iv = PacketProtection.derive_packet_key(@cipher_suite, traffic_secret)
      @traffic_secret = traffic_secret.dup
    end

    # The tag size of every QUIC version 1 AEAD.
    def tag_bytesize : Int32
      16
    end

    # The most packets one key may seal (RFC 9001 §6.6): 2^23 for
    # AES-128-GCM and AES-256-GCM, and 2^62 for ChaCha20-Poly1305, whose
    # limit is past the number of possible packets. The transport updates the
    # key before reaching it.
    def confidentiality_limit : UInt64
      @cipher_suite.tls_chacha20_poly1305_sha256? ? 1_u64 << 62 : 1_u64 << 23
    end

    # The most packets that may fail authentication across every key of a
    # connection (RFC 9001 §6.6): 2^52 for AES-128-GCM and AES-256-GCM, and
    # 2^36 for ChaCha20-Poly1305. The transport closes the connection with
    # AEAD_LIMIT_REACHED on reaching it.
    def integrity_limit : UInt64
      @cipher_suite.tls_chacha20_poly1305_sha256? ? 1_u64 << 36 : 1_u64 << 52
    end

    # Returns the protected payload: *plaintext* encrypted and followed by
    # the tag, with *header* (the unprotected header, packet number
    # included) as associated data and the IV XORed with the packet number
    # as nonce (§5.3).
    def seal(packet_number : UInt64, header : Bytes, plaintext : Bytes) : Bytes
      ciphertext_and_tag = Bytes.new(plaintext.size + tag_bytesize)
      seal(packet_number, header, plaintext, into: ciphertext_and_tag)
      ciphertext_and_tag
    end

    # Seals as `seal` does, writing the ciphertext and tag into the front of
    # *ciphertext_and_tag_storage*, which holds at least `tag_bytesize`
    # bytes more than *plaintext* and does not overlap it. Returns the
    # number of bytes written.
    def seal(packet_number : UInt64, header : Bytes, plaintext : Bytes, *, into ciphertext_and_tag_storage : Bytes) : Int32
      sealed_bytesize = plaintext.size + tag_bytesize
      if ciphertext_and_tag_storage.size < sealed_bytesize
        raise Crypto::OutputSizeMismatch.new("the protected payload is #{sealed_bytesize} bytes, the buffer holds #{ciphertext_and_tag_storage.size}")
      end
      @authenticated_encryption.encrypt(plaintext, into: ciphertext_and_tag_storage[0, sealed_bytesize],
        nonce: nonce_for(packet_number), associated_data: header)
      sealed_bytesize
    ensure
      Crypto::SecretWiping.wipe(@nonce)
    end

    # Returns the plaintext of a protected payload, or nil when it fails
    # authentication (§5.3); the transport drops such a packet.
    def open(packet_number : UInt64, header : Bytes, ciphertext_and_tag : Bytes) : Bytes?
      return nil if ciphertext_and_tag.size < tag_bytesize
      plaintext = Bytes.new(ciphertext_and_tag.size - tag_bytesize)
      return nil unless open(packet_number, header, ciphertext_and_tag, into: plaintext)
      plaintext
    end

    # Opens as `open` does, decrypting into the front of *plaintext_storage*,
    # which holds at least `tag_bytesize` bytes fewer than
    # *ciphertext_and_tag* and does not overlap it. Returns the plaintext's
    # size, or nil (with the front of the storage zeroed) when the payload
    # fails authentication.
    def open(packet_number : UInt64, header : Bytes, ciphertext_and_tag : Bytes, *, into plaintext_storage : Bytes) : Int32?
      return nil if ciphertext_and_tag.size < tag_bytesize
      plaintext_bytesize = ciphertext_and_tag.size - tag_bytesize
      if plaintext_storage.size < plaintext_bytesize
        raise Crypto::OutputSizeMismatch.new("the plaintext is #{plaintext_bytesize} bytes, the buffer holds #{plaintext_storage.size}")
      end
      is_authentic = @authenticated_encryption.decrypt(ciphertext_and_tag, into: plaintext_storage[0, plaintext_bytesize],
        nonce: nonce_for(packet_number), associated_data: header)
      is_authentic ? plaintext_bytesize : nil
    ensure
      Crypto::SecretWiping.wipe(@nonce)
    end

    # Returns the 5-byte header protection mask for the 16-byte *sample* of
    # a packet's protected payload (§5.4). Both directions use it: the
    # writer to apply the mask, the reader to remove it.
    def header_protection_mask(sample : Bytes) : Bytes
      raise Crypto::KeyWiped.new("this packet protection was wiped") if @is_wiped
      @header_protection_key.mask(sample)
    end

    # Writes the mask for *sample* into *mask*, which holds 5 bytes, as
    # `header_protection_mask` returns it; allocates nothing, for a
    # transport's per-packet path.
    def header_protection_mask(sample : Bytes, into mask : Bytes) : Nil
      raise Crypto::KeyWiped.new("this packet protection was wiped") if @is_wiped
      @header_protection_key.mask(sample, into: mask)
    end

    # Returns the next key phase's protection (§6.1): the traffic secret
    # moved forward with the label `quic ku`, and the same header
    # protection key. This generation stays usable until it is wiped.
    def next_generation : PacketProtection
      raise Crypto::KeyWiped.new("this packet protection was wiped") if @is_wiped
      hash = @cipher_suite.hash_algorithm
      next_traffic_secret = TLS::KeySchedule.expand_label(hash, @traffic_secret, "quic ku", Bytes.empty, hash.bytesize)
      PacketProtection.new(@cipher_suite, next_traffic_secret, @header_protection_key.share)
    ensure
      next_traffic_secret.try { |secret| Crypto::SecretWiping.wipe(secret) }
    end

    # Wipes this generation's packet key, IV and traffic secret, and the
    # header protection key once no other generation holds it. Afterward
    # every method but `wipe` and `tag_bytesize` raises `Crypto::KeyWiped`.
    def wipe : Nil
      return if @is_wiped
      @is_wiped = true
      @authenticated_encryption.wipe
      Crypto::SecretWiping.wipe(@iv)
      Crypto::SecretWiping.wipe(@traffic_secret)
      @header_protection_key.release
    end

    # :nodoc:
    #
    # Returns the AEAD and the IV of *traffic_secret* (§5.1).
    def self.derive_packet_key(cipher_suite : TLS::CipherSuite, traffic_secret : Bytes) : {Crypto::V1::AuthenticatedEncryption, Bytes}
      hash = cipher_suite.hash_algorithm
      key = TLS::KeySchedule.expand_label(hash, traffic_secret, "quic key", Bytes.empty, cipher_suite.key_bytesize)
      iv = TLS::KeySchedule.expand_label(hash, traffic_secret, "quic iv", Bytes.empty, TLS::KeySchedule::IV_BYTESIZE)
      {cipher_suite.build_authenticated_encryption(key), iv}
    ensure
      key.try { |bytes| Crypto::SecretWiping.wipe(bytes) }
    end

    # The IV with the packet number, as 64 big-endian bits, XORed into its
    # last 8 bytes (§5.3).
    private def nonce_for(packet_number : UInt64) : Bytes
      raise Crypto::KeyWiped.new("this packet protection was wiped") if @is_wiped
      raise ArgumentError.new("the packet number #{packet_number} is past 2^62 - 1") if packet_number > LARGEST_PACKET_NUMBER
      @iv.copy_to(@nonce)
      8.times do |index|
        @nonce[TLS::KeySchedule::IV_BYTESIZE - 1 - index] ^= ((packet_number >> (8 * index)) & 0xFF).to_u8
      end
      @nonce
    end
  end
end
