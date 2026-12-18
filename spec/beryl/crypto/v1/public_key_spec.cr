require "../../../spec_helper"
require "big"

private alias X25519 = Beryl::Crypto::V1::X25519
private alias Ed25519 = Beryl::Crypto::V1::Ed25519
private alias P256 = Beryl::Crypto::V1::P256
private alias P384 = Beryl::Crypto::V1::P384
private alias SignatureFormat = Beryl::Crypto::V1::SignatureFormat

describe "Beryl::Crypto public-key convenience calls" do
  it "signs and verifies with Ed25519" do
    signing_key = Beryl::Crypto.generate_signing_key
    signature = Beryl::Crypto.sign("a message", signing_key: signing_key)
    signature.size.should eq(64)
    Beryl::Crypto.verify_signature("a message", signature, verification_key: signing_key.verification_key).should be_true
    Beryl::Crypto.verify_signature("another message", signature, verification_key: signing_key.verification_key).should be_false
  end

  it "agrees on one shared secret with X25519" do
    alice = Beryl::Crypto.generate_key_agreement_key
    bob = Beryl::Crypto.generate_key_agreement_key
    shared = Beryl::Crypto.agree_on_shared_secret(alice, bob.public_key)
    shared.should_not be_nil
    shared.should eq(Beryl::Crypto.agree_on_shared_secret(bob, alice.public_key))
  end
end

describe Beryl::Crypto::V1::X25519 do
  it "refuses the all-zero shared secret of a point of small order" do
    private_key = X25519::PrivateKey.generate
    private_key.shared_secret(X25519::PublicKey.new(Bytes.new(32))).should be_nil
  end

  it "derives the public key through edwards25519 as the ladder does" do
    100.times do
      secret = Random::Secure.random_bytes(32)
      X25519.multiply_base_point(secret).should eq(X25519.scalar_multiply(secret, X25519::BASE_POINT_U))
    end
    X25519.multiply_base_point(Bytes.new(32)).should eq(X25519.scalar_multiply(Bytes.new(32), X25519::BASE_POINT_U))
  end

  it "keeps the private key it was given" do
    secret = Bytes.new(32) { |index| index.to_u8 }
    X25519::PrivateKey.new(secret).to_slice.should eq(secret)
  end
end

describe Beryl::Crypto::V1::X25519::PublicKey do
  describe ".new" do
    it "accepts a valid 32-byte peer public key for key agreement" do
      alice = X25519::PrivateKey.generate
      bob = X25519::PrivateKey.generate
      decoded_bob_public = X25519::PublicKey.new(bob.public_key.to_slice)
      shared = alice.shared_secret(decoded_bob_public)
      shared.should_not be_nil
      shared.should eq(bob.shared_secret(alice.public_key))
    end

    context "at the boundary: exact 32-byte all-zero and all-0xff public keys" do
      it "accepts 32-byte all-zero and all-0xff public keys" do
        all_zero = Bytes.new(32, 0x00_u8)
        all_ones = Bytes.new(32, 0xff_u8)
        X25519::PublicKey.new(all_zero).to_slice.should eq(all_zero)
        X25519::PublicKey.new(all_ones).to_slice.should eq(all_ones)
      end
    end

    context "just past the boundary: 0, 31, and 33-byte public keys" do
      it "refuses 0, 31, and 33-byte public keys with KeySizeMismatch and the exact error message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            X25519::PublicKey.new(Bytes.new(bad_size, 0x09_u8))
          end
          error.message.should eq("an X25519 public key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end
end

describe Beryl::Crypto::V1::X25519::PrivateKey do
  describe ".new" do
    it "accepts a valid 32-byte private key for key agreement" do
      alice = X25519::PrivateKey.new(Bytes.new(32) { |index| (index + 1).to_u8 })
      bob = X25519::PrivateKey.new(Bytes.new(32) { |index| (index + 0x41).to_u8 })
      shared = alice.shared_secret(bob.public_key)
      shared.should_not be_nil
      shared.should eq(bob.shared_secret(alice.public_key))
    end

    context "at the boundary: exact 32-byte all-zero and all-0xff private keys" do
      it "accepts 32-byte all-zero and all-0xff private keys and derives a matching shared secret" do
        all_zero = Bytes.new(32, 0x00_u8)
        all_ones = Bytes.new(32, 0xff_u8)
        alice = X25519::PrivateKey.new(all_zero)
        bob = X25519::PrivateKey.new(all_ones)
        alice.to_slice.should eq(all_zero)
        bob.to_slice.should eq(all_ones)

        shared = alice.shared_secret(bob.public_key)
        shared.should_not be_nil
        shared.should eq(bob.shared_secret(alice.public_key))
      end
    end

    context "just past the boundary: 0, 31, and 33-byte private keys" do
      it "refuses 0, 31, and 33-byte private keys with KeySizeMismatch and the exact error message" do
        {0, 31, 33}.each do |bad_size|
          error = expect_raises(Beryl::Crypto::KeySizeMismatch) do
            X25519::PrivateKey.new(Bytes.new(bad_size, 0x01_u8))
          end
          error.message.should eq("an X25519 private key is 32 bytes, not #{bad_size}")
        end
      end
    end
  end
end

describe Beryl::Crypto::V1::Ed25519 do
  it "refuses a public key that is not a point" do
    # y = 2 has no x on edwards25519.
    encoded = Bytes.new(32)
    encoded[0] = 2_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey) { Ed25519::VerificationKey.new(encoded) }
  end

  it "refuses a public key whose y is not below p" do
    encoded = Bytes.new(32, 0xff_u8)
    encoded[0] = 0xee_u8
    encoded[31] = 0x7f_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey) { Ed25519::VerificationKey.new(encoded) }
  end

  it "refuses a signature whose S is not below L" do
    signing_key = Ed25519::SigningKey.generate
    signature = signing_key.sign("message")
    group_order = Beryl::Crypto::V1::Edwards25519Group::GROUP_ORDER
    carry = 0
    32.times do |index|
      sum = signature[32 + index].to_i32 + group_order[index] + carry
      signature[32 + index] = (sum & 0xff).to_u8
      carry = sum >> 8
    end
    signing_key.verification_key.verify("message", signature).should be_false
  end

  it "refuses signatures of the wrong length" do
    signing_key = Ed25519::SigningKey.generate
    signing_key.verification_key.verify("message", signing_key.sign("message")[0, 63]).should be_false
  end
end

describe Beryl::Crypto::V1::Edwards25519VerificationArithmetic do
  it "gives the encoding of the group's own double-scalar multiplication, sparse and full scalars alike" do
    group = Beryl::Crypto::V1::Edwards25519Group
    random = Random.new(25519)
    list_of_scalars = [Bytes.new(32), Bytes.new(32) { |index| index == 0 ? 1_u8 : 0_u8 },
                       Bytes.new(32) { |index| index == 31 ? 0x10_u8 : 0_u8 }, Bytes.new(32) { 0xff_u8 }]
    40.times do
      scalar = Bytes.new(32)
      random.random_bytes(scalar)
      scalar[31] &= 0x1f_u8
      list_of_scalars << scalar
    end
    point = group.multiply_base(Bytes.new(32) { |index| (index * 7 + 3).to_u8 }).negate
    list_of_scalars.each_with_index do |first_scalar, index|
      second_scalar = list_of_scalars[(index * 5 + 1) % list_of_scalars.size]
      expected = group.multiply_and_add_public(first_scalar, point, second_scalar).encode
      Beryl::Crypto::V1::Edwards25519VerificationArithmetic.multiply_and_add_encoded(first_scalar, point, second_scalar).should eq(expected)
    end
  end
end

describe Beryl::Crypto::V1::P256 do
  it "signs, verifies and agrees in both encodings" do
    private_key = P256::PrivateKey.generate
    {SignatureFormat::DER, SignatureFormat::FixedWidth}.each do |format|
      signature = private_key.sign("a message", format: format)
      private_key.public_key.verify("a message", signature, format: format).should be_true
      private_key.public_key.verify("a message!", signature, format: format).should be_false
    end
    peer = P256::PrivateKey.generate
    private_key.shared_secret(peer.public_key).should eq(peer.shared_secret(private_key.public_key))
  end

  it "decodes its own compressed and uncompressed points" do
    public_key = P256::PrivateKey.generate.public_key
    P256::PublicKey.new(public_key.to_compressed).should eq(public_key)
    P256::PublicKey.new(public_key.to_uncompressed).should eq(public_key)
  end

  it "refuses a private key of zero or one not below n" do
    expect_raises(Beryl::Crypto::InvalidPrivateKey) { P256::PrivateKey.new(Bytes.new(32)) }
    expect_raises(Beryl::Crypto::InvalidPrivateKey) { P256::PrivateKey.new(P256::Arithmetic::GROUP_ORDER.dup) }
    expect_raises(Beryl::Crypto::KeySizeMismatch) { P256::PrivateKey.new(Bytes.new(31, 1_u8)) }
  end

  it "refuses points off the curve, at infinity, or with a coordinate not below p" do
    point = P256::PrivateKey.generate.public_key.to_uncompressed
    point[64] ^= 1_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey) { P256::PublicKey.new(point) }
    expect_raises(Beryl::Crypto::InvalidPublicKey) { P256::PublicKey.new(Bytes[0x00]) }
    too_large = Bytes.new(65, 0xff_u8)
    too_large[0] = 0x04_u8
    expect_raises(Beryl::Crypto::InvalidPublicKey) { P256::PublicKey.new(too_large) }
  end

  it "refuses DER that is not strict" do
    private_key = P256::PrivateKey.generate
    signature = private_key.sign("message")
    public_key = private_key.public_key
    public_key.verify("message", signature).should be_true
    with_trailing_byte = Bytes.new(signature.size + 1)
    signature.copy_to(with_trailing_byte)
    public_key.verify("message", with_trailing_byte).should be_false
    long_form = Bytes.new(signature.size + 1)
    long_form[0] = 0x30_u8
    long_form[1] = 0x81_u8
    long_form[2] = signature[1]
    signature[2, signature.size - 2].copy_to(long_form[3, signature.size - 2])
    public_key.verify("message", long_form).should be_false
  end

  it "signs the same digest the same way twice (RFC 6979)" do
    private_key = P256::PrivateKey.generate
    private_key.sign("message").should eq(private_key.sign("message"))
  end
end

describe Beryl::Crypto::V1::P384 do
  it "runs the module's ECDH example with the fully qualified public key type: a 48-byte secret" do
    peer_point = Beryl::Crypto::V1::P384::PrivateKey.generate.public_key.to_uncompressed
    private_key = Beryl::Crypto::V1::P384::PrivateKey.generate
    private_key.shared_secret(Beryl::Crypto::V1::P384::PublicKey.new(peer_point)).size.should eq(48)
  end

  it "refuses signatures over another message" do
    private_scalar = Bytes.new(48) { |index| (index + 1).to_u8 }
    point = P384::Arithmetic.encode_uncompressed(P384::Arithmetic.multiply_generator(private_scalar))
    public_key = P384::PublicKey.new(point)
    public_key.verify("message", Bytes.new(96, 1_u8), format: SignatureFormat::FixedWidth).should be_false
    public_key.verify("message", Bytes.new(96), format: SignatureFormat::FixedWidth).should be_false
  end

  it "signs, verifies and agrees in both encodings" do
    private_key = P384::PrivateKey.generate
    {SignatureFormat::DER, SignatureFormat::FixedWidth}.each do |format|
      signature = private_key.sign("a message", format: format)
      private_key.public_key.verify("a message", signature, format: format).should be_true
      private_key.public_key.verify("a message!", signature, format: format).should be_false
    end
    peer = P384::PrivateKey.generate
    shared_secret = private_key.shared_secret(peer.public_key)
    shared_secret.size.should eq(48)
    shared_secret.should eq(peer.shared_secret(private_key.public_key))
  end

  it "takes a private key of 48 bytes from 1 to n - 1, and refuses 0, n, empty, 47 and 49 bytes" do
    one = Bytes.new(48)
    one[47] = 1_u8
    P384::PrivateKey.new(one).public_key.to_uncompressed.should eq(P384::Arithmetic.encode_uncompressed(P384::Arithmetic.generator))
    order_minus_one = P384::Arithmetic::GROUP_ORDER.dup
    order_minus_one[47] &-= 1
    P384::PrivateKey.new(order_minus_one).public_key.to_uncompressed.should eq(
      P384::Arithmetic.encode_uncompressed(P384::Arithmetic.generator.negate))
    expect_raises(Beryl::Crypto::InvalidPrivateKey, "a P-384 private key must be between 1 and the group order minus 1") { P384::PrivateKey.new(Bytes.new(48)) }
    expect_raises(Beryl::Crypto::InvalidPrivateKey, "a P-384 private key must be between 1 and the group order minus 1") { P384::PrivateKey.new(P384::Arithmetic::GROUP_ORDER.dup) }
    expect_raises(Beryl::Crypto::KeySizeMismatch, "a P-384 private key is 48 bytes, not 0") { P384::PrivateKey.new(Bytes.empty) }
    expect_raises(Beryl::Crypto::KeySizeMismatch, "a P-384 private key is 48 bytes, not 47") { P384::PrivateKey.new(Bytes.new(47, 1_u8)) }
    expect_raises(Beryl::Crypto::KeySizeMismatch, "a P-384 private key is 48 bytes, not 49") { P384::PrivateKey.new(Bytes.new(49, 1_u8)) }
  end

  it "wipes its scalar" do
    private_key = P384::PrivateKey.generate
    private_key.wipe
    private_key.to_slice.all?(&.zero?).should be_true
  end
end

private def ecdsa_bigint_to_bytes(value : BigInt, bytesize : Int32) : Bytes
  bytes = Bytes.new(bytesize)
  remaining = value
  (bytesize - 1).downto(0) do |index|
    bytes[index] = (remaining & 0xff).to_u8
    remaining >>= 8
  end
  bytes
end

private def ecdsa_bytes_to_bigint(bytes : Bytes) : BigInt
  value = BigInt.new(0)
  bytes.each { |byte| value = (value << 8) | byte }
  value
end

private def encode_strict_der_integer(bytes : Bytes) : Bytes
  start = 0
  while start < bytes.size - 1 && bytes[start] == 0_u8
    start += 1
  end
  trimmed = bytes[start..]
  needs_zero = (trimmed[0] & 0x80_u8) != 0_u8
  length = trimmed.size + (needs_zero ? 1 : 0)
  result = Bytes.new(2 + length)
  result[0] = 0x02_u8
  result[1] = length.to_u8
  offset = 2
  if needs_zero
    result[offset] = 0x00_u8
    offset += 1
  end
  trimmed.copy_to(result[offset, trimmed.size])
  result
end

private def encode_strict_der_ecdsa(encoded_r : Bytes, encoded_s : Bytes) : Bytes
  r_der = encode_strict_der_integer(encoded_r)
  s_der = encode_strict_der_integer(encoded_s)
  body_size = r_der.size + s_der.size
  result = Bytes.new(2 + body_size)
  result[0] = 0x30_u8
  result[1] = body_size.to_u8
  r_der.copy_to(result[2, r_der.size])
  s_der.copy_to(result[2 + r_der.size, s_der.size])
  result
end

describe "FIPS 186-5 ECDSA private scalar and signature component limits (#203)" do
  {% for curve in [{P256, "P-256", 32}, {P384, "P-384", 48}] %}
    describe {{ curve[1] }} do
      it "accepts private scalar d = 1 and d = n - 1 and refuses 0, n, and n + 1 (FIPS 186-5 §6.2.1, #166)" do
        bytesize = {{ curve[2] }}
        order = ecdsa_bytes_to_bigint({{ curve[0] }}::Arithmetic::GROUP_ORDER)

        # Smallest valid: d = 1 produces the generator G.
        one = ecdsa_bigint_to_bytes(BigInt.new(1), bytesize)
        {{ curve[0] }}::PrivateKey.new(one).public_key.to_uncompressed.should eq(
          {{ curve[0] }}::Arithmetic.encode_uncompressed({{ curve[0] }}::Arithmetic.generator))

        # Largest valid: d = n - 1 produces -G.
        order_minus_one = ecdsa_bigint_to_bytes(order - 1, bytesize)
        {{ curve[0] }}::PrivateKey.new(order_minus_one).public_key.to_uncompressed.should eq(
          {{ curve[0] }}::Arithmetic.encode_uncompressed({{ curve[0] }}::Arithmetic.generator.negate))

        # One step below (0) and above (n, n + 1) raise InvalidPrivateKey with exact message.
        [
          Bytes.new(bytesize),
          ecdsa_bigint_to_bytes(order, bytesize),
          ecdsa_bigint_to_bytes(order + 1, bytesize),
        ].each do |bad_scalar|
          expect_raises(Beryl::Crypto::InvalidPrivateKey, /\Aa {{ curve[1].id }} private key must be between 1 and the group order minus 1\z/) do
            {{ curve[0] }}::PrivateKey.new(bad_scalar)
          end
        end
      end

      it "verifies signatures at accepted edges (s = 1, s = n - 1, and twin n - s) and refuses r or s in {0, n, n + 1} in both FixedWidth and DER (FIPS 186-5 §6.4.2, #169)" do
        bytesize = {{ curve[2] }}
        order = ecdsa_bytes_to_bigint({{ curve[0] }}::Arithmetic::GROUP_ORDER)

        # Real signature and its malleable twin (r, n - s) both verify.
        signing_key = {{ curve[0] }}::PrivateKey.generate
        message = "FIPS 186-5 ECDSA boundary message"
        fixed_sig = signing_key.sign(message, format: SignatureFormat::FixedWidth)
        valid_r = fixed_sig[0, bytesize]
        valid_s = fixed_sig[bytesize, bytesize]
        twin_s = ecdsa_bigint_to_bytes(order - ecdsa_bytes_to_bigint(valid_s), bytesize)

        signing_key.public_key.verify(message, valid_r + valid_s, format: SignatureFormat::FixedWidth).should be_true
        signing_key.public_key.verify(message, valid_r + twin_s, format: SignatureFormat::FixedWidth).should be_true
        signing_key.public_key.verify(message, encode_strict_der_ecdsa(valid_r, valid_s), format: SignatureFormat::DER).should be_true
        signing_key.public_key.verify(message, encode_strict_der_ecdsa(valid_r, twin_s), format: SignatureFormat::DER).should be_true

        # Construct a valid signature whose s is at the exact accepted edges s = 1 and s = n - 1:
        # s = k^-1 (z + r * d) mod n == 1  <=>  z = (k - r * d) mod n.
        scalar_d = BigInt.new(7)
        nonce_k = BigInt.new(11)
        edge_key = {{ curve[0] }}::PrivateKey.new(ecdsa_bigint_to_bytes(scalar_d, bytesize))
        nonce_bytes = ecdsa_bigint_to_bytes(nonce_k, bytesize)
        r_value = ecdsa_bytes_to_bigint({{ curve[0] }}::Arithmetic.limbs_to_big_endian(
          {{ curve[0] }}::Arithmetic.x_coordinate_modulo_order({{ curve[0] }}::Arithmetic.multiply_generator(nonce_bytes))))
        digest_z = (nonce_k - r_value * scalar_d) % order
        digest_z += order if digest_z < 0
        digest_bytes = ecdsa_bigint_to_bytes(digest_z, bytesize)

        sig_s_one = edge_key.sign_with_nonce(digest_bytes, nonce_bytes, format: SignatureFormat::FixedWidth)
        edge_r = sig_s_one[0, bytesize]
        edge_s_one = sig_s_one[bytesize, bytesize]
        edge_s_one.should eq(ecdsa_bigint_to_bytes(BigInt.new(1), bytesize))
        edge_s_max = ecdsa_bigint_to_bytes(order - 1, bytesize)

        edge_key.public_key.verify_digest(digest_bytes, edge_r + edge_s_one, format: SignatureFormat::FixedWidth).should be_true
        edge_key.public_key.verify_digest(digest_bytes, edge_r + edge_s_max, format: SignatureFormat::FixedWidth).should be_true
        edge_key.public_key.verify_digest(digest_bytes, encode_strict_der_ecdsa(edge_r, edge_s_one), format: SignatureFormat::DER).should be_true
        edge_key.public_key.verify_digest(digest_bytes, encode_strict_der_ecdsa(edge_r, edge_s_max), format: SignatureFormat::DER).should be_true

        # One step below (0) and above (n, n + 1) for r alone and s alone return false in both formats.
        zero_comp = Bytes.new(bytesize)
        order_comp = ecdsa_bigint_to_bytes(order, bytesize)
        order_plus_one_comp = ecdsa_bigint_to_bytes(order + 1, bytesize)

        [
          {zero_comp, valid_s},
          {valid_r, zero_comp},
          {order_comp, valid_s},
          {valid_r, order_comp},
          {order_plus_one_comp, valid_s},
          {valid_r, order_plus_one_comp},
        ].each do |bad_r, bad_s|
          signing_key.public_key.verify(message, bad_r + bad_s, format: SignatureFormat::FixedWidth).should be_false
          signing_key.public_key.verify(message, encode_strict_der_ecdsa(bad_r, bad_s), format: SignatureFormat::DER).should be_false
        end
      end
    end
  {% end %}

  it "verifies a P-384 signature with r = n - 1 and s in {1, n - 1} in both FixedWidth and DER (FIPS 186-5 §6.4.2, #169)" do
    order = ecdsa_bytes_to_bigint(P384::Arithmetic::GROUP_ORDER)
    r_max = ecdsa_bigint_to_bytes(order - 1, 48)
    compressed = Bytes.new(49)
    compressed[0] = 0x02_u8
    r_max.copy_to(compressed[1, 48])
    public_key = P384::PublicKey.new(compressed)
    zero_digest = Bytes.new(48)
    s_one = ecdsa_bigint_to_bytes(BigInt.new(1), 48)
    s_max = ecdsa_bigint_to_bytes(order - 1, 48)

    # With z = 0, u1 = 0 and u2 = r * s^-1 = +-1 mod n, so u1*G + u2*Q = +-Q has x = n - 1 = r.
    public_key.verify_digest(zero_digest, r_max + s_one, format: SignatureFormat::FixedWidth).should be_true
    public_key.verify_digest(zero_digest, r_max + s_max, format: SignatureFormat::FixedWidth).should be_true
    public_key.verify_digest(zero_digest, encode_strict_der_ecdsa(r_max, s_one), format: SignatureFormat::DER).should be_true
    public_key.verify_digest(zero_digest, encode_strict_der_ecdsa(r_max, s_max), format: SignatureFormat::DER).should be_true
  end
end

describe "SEC 1 elliptic curve key and point limits (#201)" do
  {% for curve in [{P256, "P-256", 32, 65, 33}, {P384, "P-384", 48, 97, 49}] %}
    describe {{ curve[1] }} do
      it "accepts a {{ curve[2] }}-byte private key and refuses 0, {{ curve[2] - 1 }}, and {{ curve[2] + 1 }} bytes (SEC 1 §2.3.7, #165)" do
        valid_scalar = Bytes.new({{ curve[2] }})
        valid_scalar[{{ curve[2] - 1 }}] = 1_u8
        {{ curve[0] }}::PrivateKey.new(valid_scalar).to_slice.should eq(valid_scalar)

        expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aa {{ curve[1].id }} private key is {{ curve[2] }} bytes, not 0\z/) do
          {{ curve[0] }}::PrivateKey.new(Bytes.empty)
        end
        expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aa {{ curve[1].id }} private key is {{ curve[2] }} bytes, not {{ curve[2] - 1 }}\z/) do
          {{ curve[0] }}::PrivateKey.new(Bytes.new({{ curve[2] - 1 }}, 1_u8))
        end
        expect_raises(Beryl::Crypto::KeySizeMismatch, /\Aa {{ curve[1].id }} private key is {{ curve[2] }} bytes, not {{ curve[2] + 1 }}\z/) do
          {{ curve[0] }}::PrivateKey.new(Bytes.new({{ curve[2] + 1 }}, 1_u8))
        end
      end

      it "accepts {{ curve[3] }}-byte uncompressed and {{ curve[4] }}-byte compressed points and refuses one step outside (SEC 1 §2.3.4, #167)" do
        generator = {{ curve[0] }}::Arithmetic.generator
        uncompressed = {{ curve[0] }}::Arithmetic.encode_uncompressed(generator)
        compressed = {{ curve[0] }}::Arithmetic.encode_compressed(generator)
        negated_compressed = {{ curve[0] }}::Arithmetic.encode_compressed(generator.negate)

        uncompressed.size.should eq({{ curve[3] }})
        compressed.size.should eq({{ curve[4] }})
        negated_compressed.size.should eq({{ curve[4] }})
        (compressed[0] ^ negated_compressed[0]).should eq(1_u8)

        decoded_uncompressed = {{ curve[0] }}::PublicKey.new(uncompressed)
        {{ curve[0] }}::PublicKey.new(compressed).should eq(decoded_uncompressed)
        {{ curve[0] }}::PublicKey.new(negated_compressed).to_compressed.should eq(negated_compressed)

        # Uncompressed one step below and above: trimmed by 1 and appended by 1.
        trimmed_uncompressed = uncompressed[0, {{ curve[3] - 1 }}]
        appended_uncompressed = uncompressed + Bytes[0x00_u8]
        # Compressed one step below and above: trimmed by 1 and appended by 1.
        trimmed_compressed = compressed[0, {{ curve[4] - 1 }}]
        appended_compressed = compressed + Bytes[0x00_u8]
        # Hybrid prefix 0x06/0x07 at uncompressed length, empty, and 1-byte point at infinity.
        hybrid_even = uncompressed.dup
        hybrid_even[0] = 0x06_u8
        hybrid_odd = uncompressed.dup
        hybrid_odd[0] = 0x07_u8

        [
          Bytes.empty,
          Bytes[0x00_u8],
          trimmed_uncompressed,
          appended_uncompressed,
          trimmed_compressed,
          appended_compressed,
          hybrid_even,
          hybrid_odd,
        ].each do |bad_encoding|
          expect_raises(Beryl::Crypto::InvalidPublicKey, /\Athe bytes do not encode a {{ curve[1].id }} public key\z/) do
            {{ curve[0] }}::PublicKey.new(bad_encoding)
          end
        end
      end

      it "accepts valid coordinates including x = 0 and refuses x = p, y = p, compressed x = p, off-curve, and (0, 0) (SEC 1 §2.3.4, #168)" do
        bytesize = {{ curve[2] }}
        field_prime = {{ curve[0] }}::Arithmetic::FIELD_PRIME
        generator_uncompressed = {{ curve[0] }}::Arithmetic.encode_uncompressed({{ curve[0] }}::Arithmetic.generator)
        {{ curve[0] }}::PublicKey.new(generator_uncompressed).to_uncompressed.should eq(generator_uncompressed)

        # Smallest valid x coordinate: x = 0 is on both P-256 and P-384 (b is a quadratic residue mod p).
        x_zero_even = Bytes.new(1 + bytesize)
        x_zero_even[0] = 0x02_u8
        x_zero_key = {{ curve[0] }}::PublicKey.new(x_zero_even)
        x_zero_key.to_uncompressed[1, bytesize].should eq(Bytes.new(bytesize))
        {{ curve[0] }}::PublicKey.new(x_zero_key.to_uncompressed).should eq(x_zero_key)

        x_zero_odd = Bytes.new(1 + bytesize)
        x_zero_odd[0] = 0x03_u8
        {{ curve[0] }}::PublicKey.new(x_zero_odd).to_uncompressed[1, bytesize].should eq(Bytes.new(bytesize))

        # Uncompressed with x = p (and valid y = Gy).
        x_eq_p = generator_uncompressed.dup
        field_prime.copy_to(x_eq_p[1, bytesize])

        # Uncompressed with y = p (and valid x = Gx).
        y_eq_p = generator_uncompressed.dup
        field_prime.copy_to(y_eq_p[1 + bytesize, bytesize])

        # Compressed with x = p (both parity prefixes 0x02 and 0x03).
        compressed_even_p = Bytes.new(1 + bytesize)
        compressed_even_p[0] = 0x02_u8
        field_prime.copy_to(compressed_even_p[1, bytesize])

        compressed_odd_p = Bytes.new(1 + bytesize)
        compressed_odd_p[0] = 0x03_u8
        field_prime.copy_to(compressed_odd_p[1, bytesize])

        # Off-curve (y altered by 1) and (0, 0).
        off_curve = generator_uncompressed.dup
        off_curve[2 * bytesize] ^= 1_u8
        origin_point = Bytes.new(1 + 2 * bytesize)
        origin_point[0] = 0x04_u8

        [x_eq_p, y_eq_p, compressed_even_p, compressed_odd_p, off_curve, origin_point].each do |bad_point|
          expect_raises(Beryl::Crypto::InvalidPublicKey, /\Athe bytes do not encode a {{ curve[1].id }} public key\z/) do
            {{ curve[0] }}::PublicKey.new(bad_point)
          end
        end
      end
    end
  {% end %}

  it "accepts the largest reachable field coordinates (P-256 x = p - 3, y = p - 1; P-384 x = p - 1, y = p - 1) and smallest y = 1 (SEC 1 §2.3.4, #168)" do
    # P-256: x = p - 1 and x = p - 2 are quadratic nonresidues mod p, so x = p - 3
    # is the largest reachable x coordinate; y = p - 1 is the largest y coordinate
    # (and its negation y = 1 is the smallest reachable y since prime-order curves
    # have no order-2 points with y = 0).
    p256_p_minus_3 = P256::Arithmetic::FIELD_PRIME.dup
    p256_p_minus_3[31] &-= 3_u8
    p256_y_for_max_x = "19719bebf6aea13f25c96dfd7c71f5225d4c8fc09eb5a0ab9f39e9178e55c121".hexbytes
    p256_max_x_uncompressed = Bytes.new(65)
    p256_max_x_uncompressed[0] = 0x04_u8
    p256_p_minus_3.copy_to(p256_max_x_uncompressed[1, 32])
    p256_y_for_max_x.copy_to(p256_max_x_uncompressed[33, 32])
    p256_max_x_key = P256::PublicKey.new(p256_max_x_uncompressed)
    p256_max_x_key.to_uncompressed.should eq(p256_max_x_uncompressed)
    P256::PublicKey.new(p256_max_x_key.to_compressed).should eq(p256_max_x_key)

    p256_p_minus_1 = P256::Arithmetic::FIELD_PRIME.dup
    p256_p_minus_1[31] &-= 1_u8
    p256_x_for_max_y = "09e78d4ef60d05f750f6636209092bc43cbdd6b47e11a9de20a9feb2a50bb96c".hexbytes
    p256_max_y_uncompressed = Bytes.new(65)
    p256_max_y_uncompressed[0] = 0x04_u8
    p256_x_for_max_y.copy_to(p256_max_y_uncompressed[1, 32])
    p256_p_minus_1.copy_to(p256_max_y_uncompressed[33, 32])
    p256_max_y_key = P256::PublicKey.new(p256_max_y_uncompressed)
    p256_max_y_key.to_uncompressed.should eq(p256_max_y_uncompressed)
    P256::PublicKey.new(p256_max_y_key.to_compressed).should eq(p256_max_y_key)

    p256_min_y_uncompressed = Bytes.new(65)
    p256_min_y_uncompressed[0] = 0x04_u8
    p256_x_for_max_y.copy_to(p256_min_y_uncompressed[1, 32])
    p256_min_y_uncompressed[64] = 0x01_u8
    p256_min_y_key = P256::PublicKey.new(p256_min_y_uncompressed)
    p256_min_y_key.to_uncompressed.should eq(p256_min_y_uncompressed)
    P256::PublicKey.new(p256_min_y_key.to_compressed).should eq(p256_min_y_key)

    # P-384: x = p - 1 and y = p - 1 are both reachable on the curve (and y = 1).
    p384_p_minus_1 = P384::Arithmetic::FIELD_PRIME.dup
    p384_p_minus_1[47] &-= 1_u8
    p384_max_x_compressed = Bytes.new(49)
    p384_max_x_compressed[0] = 0x02_u8
    p384_p_minus_1.copy_to(p384_max_x_compressed[1, 48])
    p384_max_x_key = P384::PublicKey.new(p384_max_x_compressed)
    p384_max_x_key.to_uncompressed[1, 48].should eq(p384_p_minus_1)
    P384::PublicKey.new(p384_max_x_key.to_uncompressed).should eq(p384_max_x_key)

    p384_x_for_max_y = "2261b2bf605c22f2f3aef6338719b2c486388ad5240719a5257315969ef01ba27f0a104c89704773a81fdabee6ab5c78".hexbytes
    p384_max_y_uncompressed = Bytes.new(97)
    p384_max_y_uncompressed[0] = 0x04_u8
    p384_x_for_max_y.copy_to(p384_max_y_uncompressed[1, 48])
    p384_p_minus_1.copy_to(p384_max_y_uncompressed[49, 48])
    p384_max_y_key = P384::PublicKey.new(p384_max_y_uncompressed)
    p384_max_y_key.to_uncompressed.should eq(p384_max_y_uncompressed)
    P384::PublicKey.new(p384_max_y_key.to_compressed).should eq(p384_max_y_key)

    p384_min_y_uncompressed = Bytes.new(97)
    p384_min_y_uncompressed[0] = 0x04_u8
    p384_x_for_max_y.copy_to(p384_min_y_uncompressed[1, 48])
    p384_min_y_uncompressed[96] = 0x01_u8
    p384_min_y_key = P384::PublicKey.new(p384_min_y_uncompressed)
    p384_min_y_key.to_uncompressed.should eq(p384_min_y_uncompressed)
    P384::PublicKey.new(p384_min_y_key.to_compressed).should eq(p384_min_y_key)
  end
end

# The generator multiplication writes its scalar in odd digits, and the
# variable-point one keeps a stand-in point while its sum is still infinity
# and reads a real multiple for each digit 0, so scalars with
# long runs of zero windows, at the bottom, in the middle or at the top,
# are where they could go wrong. Each is checked against the variable-time
# multiplication of signature verification.
module SparseScalarCheck
  def self.list_of_scalars(bytesize : Int32, group_order : Bytes) : Array(Bytes)
    list_of_scalars = [] of Bytes
    [1, 2, 3, 15, 16, 17, 31, 32, 33, 1023, 1024, 1025].each do |small|
      scalar = Bytes.new(bytesize)
      scalar[bytesize - 1] = (small & 0xff).to_u8
      scalar[bytesize - 2] = (small >> 8).to_u8
      list_of_scalars << scalar
    end
    (0...bytesize * 8 - 1).step(7) do |bit|
      scalar = Bytes.new(bytesize)
      scalar[bytesize - 1 - bit // 8] = (1 << (bit % 8)).to_u8
      list_of_scalars << scalar
      both_ends = scalar.dup
      both_ends[bytesize - 1] |= 1_u8
      list_of_scalars << both_ends
    end
    order_minus_one = group_order.dup
    order_minus_one[bytesize - 1] &-= 1
    list_of_scalars << order_minus_one
    order_minus_two = group_order.dup
    order_minus_two[bytesize - 1] &-= 2
    list_of_scalars << order_minus_two
    list_of_scalars
  end
end

{% for curve in [{"P-256", "P256"}, {"P-384", "P384"}] %}
  describe "{{ curve[0].id }} constant-time multiplication by sparse scalars" do
    it "matches the variable-time multiplication of the generator" do
      zero = Bytes.new({{ curve[1].id }}::Arithmetic::BYTESIZE)
      SparseScalarCheck.list_of_scalars({{ curve[1].id }}::Arithmetic::BYTESIZE, {{ curve[1].id }}::Arithmetic::GROUP_ORDER).each do |scalar|
        expected = {{ curve[1].id }}::Arithmetic.encode_uncompressed({{ curve[1].id }}::Arithmetic.multiply_and_add_public(scalar, {{ curve[1].id }}::Arithmetic.generator, zero))
        {{ curve[1].id }}::Arithmetic.encode_uncompressed({{ curve[1].id }}::Arithmetic.multiply_generator(scalar)).should eq(expected)
      end
    end

    it "matches the variable-time multiplication of another point" do
      zero = Bytes.new({{ curve[1].id }}::Arithmetic::BYTESIZE)
      point_scalar = Random::Secure.random_bytes({{ curve[1].id }}::Arithmetic::BYTESIZE)
      point_scalar[0] = 0_u8
      point = {{ curve[1].id }}::Arithmetic.multiply_and_add_public(point_scalar, {{ curve[1].id }}::Arithmetic.generator, zero)
      multiples = {{ curve[1].id }}::Arithmetic.multiples_of(point)
      SparseScalarCheck.list_of_scalars({{ curve[1].id }}::Arithmetic::BYTESIZE, {{ curve[1].id }}::Arithmetic::GROUP_ORDER).each do |scalar|
        expected = {{ curve[1].id }}::Arithmetic.encode_uncompressed({{ curve[1].id }}::Arithmetic.multiply_and_add_public(zero, point, scalar))
        {{ curve[1].id }}::Arithmetic.encode_uncompressed({{ curve[1].id }}::Arithmetic.multiply_constant_time(scalar, multiples)).should eq(expected)
      end
    end

    it "gives infinity for the scalar 0" do
      zero = Bytes.new({{ curve[1].id }}::Arithmetic::BYTESIZE)
      multiples = {{ curve[1].id }}::Arithmetic.multiples_of({{ curve[1].id }}::Arithmetic.generator)
      {{ curve[1].id }}::Arithmetic.neutral_bit({{ curve[1].id }}::Arithmetic.multiply_generator(zero)).should eq(1_u64)
      {{ curve[1].id }}::Arithmetic.neutral_bit({{ curve[1].id }}::Arithmetic.multiply_constant_time(zero, multiples)).should eq(1_u64)
    end
  end
{% end %}

{% for curve in [{"P-256", "P256"}, {"P-384", "P384"}] %}
  describe "{{ curve[0].id }} odd digits of the generator multiplication" do
    it "sum to the scalar made odd, every one of them odd and from -31 to 31" do
      order = BigInt.new({{ curve[1].id }}::Arithmetic::GROUP_ORDER.hexstring, 16)
      list_of_scalars = SparseScalarCheck.list_of_scalars({{ curve[1].id }}::Arithmetic::BYTESIZE, {{ curve[1].id }}::Arithmetic::GROUP_ORDER) + [Bytes.new({{ curve[1].id }}::Arithmetic::BYTESIZE), Random::Secure.random_bytes({{ curve[1].id }}::Arithmetic::BYTESIZE)]
      list_of_scalars.each do |scalar|
        value = BigInt.new(scalar.hexstring, 16) % order
        scalar_bytes = value.to_s(16).rjust({{ curve[1].id }}::Arithmetic::BYTESIZE * 2, '0').hexbytes
        odd_scalar = Bytes.new({{ curve[1].id }}::Arithmetic::BYTESIZE)
        is_even = {{ curve[1].id }}::Arithmetic.odd_scalar_of(scalar_bytes, odd_scalar)
        expected = value.even? ? order - value : value
        is_even.should eq(value.even? ? 1_u64 : 0_u64)
        BigInt.new(odd_scalar.hexstring, 16).should eq(expected)
        total = BigInt.new(0)
        {{ curve[1].id }}::Arithmetic::GENERATOR_WINDOW_COUNT.times do |window_index|
          index, is_negative = {{ curve[1].id }}::Arithmetic.odd_digit(odd_scalar, window_index)
          (index <= 15).should be_true
          digit = BigInt.new(2 * index + 1)
          total += (is_negative == 1 ? -digit : digit) * BigInt.new(32) ** window_index
        end
        total.should eq(expected)
      end
    end
  end
{% end %}

{% for curve in [{"P-256", "P256"}, {"P-384", "P384"}] %}
  describe "{{ curve[0].id }} stand-in of the variable-point multiplication" do
    it "is [2^e]P, never ±[d]P for a digit d from 1 to 16, at every window" do
      group_order = {{ curve[1].id }}::Arithmetic::GROUP_ORDER.hexstring.to_big_i(16)
      last_exponent = 5 + 5 * ({{ curve[1].id }}::Arithmetic::GENERATOR_WINDOW_COUNT - 1)
      residue = BigInt.new(16)
      (5..last_exponent).each do
        residue = (residue * 2) % group_order
        (1..16).each do |digit|
          (residue == digit || residue == group_order - digit).should be_false
        end
      end
    end
  end
{% end %}
