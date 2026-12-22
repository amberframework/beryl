require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1
private alias TLS = Beryl::TLS

private def expect_verification_failed(reason : Certificates::FailureReason, message : String, &) : Nil
  error = expect_raises(Certificates::VerificationFailed) { yield }
  error.reason.should eq(reason)
  error.message.should eq(message)
end

private def build_budget_ca(
  *,
  common_name : String,
  issuer_name : String,
  subject_key : V1::P256::PrivateKey,
  issuer_key : V1::P256::PrivateKey,
  include_aki : Bool = true,
  include_ski : Bool = true,
) : Certificates::Certificate
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
  ]
  if include_ski
    extensions << TestCertificateAuthority.extension("2.5.29.14", false,
      DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki)))
  end
  if include_aki
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: common_name,
    subject_public_key_info: spki, extensions: extensions,
    not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: issuer_key,
  )
end

private def build_budget_leaf(
  *,
  issuer_name : String,
  issuer_key : V1::P256::PrivateKey,
  include_aki : Bool = true,
) : Certificates::Certificate
  leaf_key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
    TestCertificateAuthority.extension("2.5.29.37", false,
      DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
    TestCertificateAuthority.extension("2.5.29.17", false,
      DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))),
    TestCertificateAuthority.extension("2.5.29.14", false,
      DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki))),
  ]
  if include_aki
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: "localhost",
    subject_public_key_info: spki, extensions: extensions,
    not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: issuer_key,
  )
end

private def build_chain_of_depth(intermediate_count : Int32) : {Certificates::Certificate, Array(Certificates::Certificate), Certificates::Certificate}
  root_key = V1::P256::PrivateKey.generate
  root = build_budget_ca(common_name: "Depth Root #{intermediate_count}", issuer_name: "Depth Root #{intermediate_count}",
    subject_key: root_key, issuer_key: root_key, include_aki: false)

  parent_name = "Depth Root #{intermediate_count}"
  parent_key = root_key
  intermediates = [] of Certificates::Certificate
  intermediate_count.times do |index|
    int_key = V1::P256::PrivateKey.generate
    int_name = "Depth Int #{intermediate_count}-#{index}"
    intermediates << build_budget_ca(common_name: int_name, issuer_name: parent_name,
      subject_key: int_key, issuer_key: parent_key)
    parent_name = int_name
    parent_key = int_key
  end

  leaf = build_budget_leaf(issuer_name: parent_name, issuer_key: parent_key)
  {root, intermediates, leaf}
end

private def build_custom_certificate(
  *,
  issuer_name : String,
  subject_name : String,
  subject_public_key_info : Bytes,
  signer : V1::P256::PrivateKey,
  version_element : Bytes? = DerWriter.context(0, DerWriter.small_integer(2)),
  raw_serial_bytes : Bytes = Bytes[0x01],
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
  extensions_element : Bytes? = nil,
) : Bytes
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  tbs_parts = [] of Bytes
  tbs_parts << version_element if version_element
  tbs_parts << DerWriter.element(0x02_u8, raw_serial_bytes)
  tbs_parts << algorithm
  tbs_parts << TestCertificateAuthority.name(issuer_name)
  tbs_parts << DerWriter.sequence(TestCertificateAuthority.time(not_before), TestCertificateAuthority.time(not_after))
  tbs_parts << TestCertificateAuthority.name(subject_name)
  tbs_parts << subject_public_key_info
  tbs_parts << extensions_element if extensions_element

  tbs = DerWriter.element(0x30_u8, DerWriter.concat(tbs_parts))
  signature = signer.sign(tbs)
  DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
end

private def build_ca_certificate(
  *,
  common_name : String,
  issuer_name : String,
  subject_key : V1::P256::PrivateKey,
  issuer_key : V1::P256::PrivateKey,
  path_length : Int32? = nil,
  name_constraints_value : Bytes? = nil,
  is_self_signed : Bool = false,
) : Certificates::Certificate
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  ski = TestCertificateAuthority.key_identifier(spki)
  bc_parts = [DerWriter.element(0x01_u8, Bytes[0xFF])]
  bc_parts << DerWriter.small_integer(path_length) if path_length
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, DerWriter.concat(bc_parts))),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(ski)),
  ]
  unless is_self_signed
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  if nc = name_constraints_value
    extensions << TestCertificateAuthority.extension("2.5.29.30", true, nc)
  end
  der = build_custom_certificate(
    issuer_name: issuer_name,
    subject_name: common_name,
    subject_public_key_info: spki,
    signer: issuer_key,
    raw_serial_bytes: Bytes[0x01, 0x02],
    extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, DerWriter.concat(extensions))),
  )
  Certificates::Certificate.new(der)
end

private def build_leaf_certificate(
  *,
  issuer_name : String,
  issuer_key : V1::P256::PrivateKey,
  raw_serial_bytes : Bytes = Bytes[0x01],
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
  san_extension : Bytes? = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))),
  eku_extension : Bytes? = TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
) : Certificates::Certificate
  leaf_key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
  ski = TestCertificateAuthority.key_identifier(spki)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki))),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(ski)),
  ]
  extensions << eku_extension if eku_extension
  extensions << san_extension if san_extension

  der = build_custom_certificate(
    issuer_name: issuer_name,
    subject_name: "localhost",
    subject_public_key_info: spki,
    signer: issuer_key,
    raw_serial_bytes: raw_serial_bytes,
    not_before: not_before,
    not_after: not_after,
    extensions_element: DerWriter.context(3, DerWriter.element(0x30_u8, DerWriter.concat(extensions))),
  )
  Certificates::Certificate.new(der)
end

# A CRL of *issuer_name* with *entry_count* revoked serial numbers, none of
# them the leaf's.
private def build_revocation_list(issuer_name : String, issuer_key : V1::P256::PrivateKey, entry_count : Int32) : Certificates::CertificateRevocationList
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  entries = IO::Memory.new
  entry_count.times do |index|
    entries.write(DerWriter.sequence(DerWriter.integer(Bytes[0x10 + index // 256, index % 256]), TestCertificateAuthority.time(Time.utc - 1.day)))
  end
  to_be_signed = DerWriter.sequence(
    DerWriter.small_integer(1), algorithm, TestCertificateAuthority.name(issuer_name),
    TestCertificateAuthority.time(Time.utc - 1.hour), TestCertificateAuthority.time(Time.utc + 1.day),
    DerWriter.element(0x30_u8, entries.to_slice),
    DerWriter.context(0, DerWriter.sequence(TestCertificateAuthority.extension("2.5.29.20", false, DerWriter.small_integer(1)))),
  )
  signature = issuer_key.sign(to_be_signed)
  Certificates::CertificateRevocationList.new(DerWriter.sequence(to_be_signed, algorithm, DerWriter.element(0x03_u8, Bytes[0_u8] + signature)))
end

# A leaf below *layer_count* layers of *copy_count* authorities each. The
# copies in one layer share a name and a key, so the paths number
# copy_count ** layer_count while the signatures stay few. No layer reaches
# a trusted root.
private def build_layered_chain(layer_count : Int32, copy_count : Int32) : {Certificates::Certificate, Array(Certificates::Certificate)}
  list_of_keys = Array.new(layer_count + 1) { V1::P256::PrivateKey.generate }
  list_of_intermediates = [] of Certificates::Certificate
  layer_count.times do |layer|
    copy_count.times do
      list_of_intermediates << build_budget_ca(common_name: "Layer #{layer}", issuer_name: "Layer #{layer + 1}",
        subject_key: list_of_keys[layer], issuer_key: list_of_keys[layer + 1])
    end
  end
  {build_budget_leaf(issuer_name: "Layer 0", issuer_key: list_of_keys[0]), list_of_intermediates}
end

# *count* authorities named "Many", each with an 8,192-bit RSA key of its own
# and the largest exponent, and a leaf that carries an RSA signature none of
# those keys made: the most processor time that 64 KiB of certificates ask for.
private def build_rsa_candidates(count : Int32) : {Certificates::Certificate, Array(Certificates::Certificate)}
  signer = V1::P256::PrivateKey.generate
  random = Random.new(296)
  list_of_authorities = Array.new(count) do
    modulus = random.random_bytes(1_024)
    modulus[0] |= 0x80
    modulus[-1] |= 1
    public_key_info = DerWriter.sequence(
      DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.1"), DerWriter.element(0x05_u8, Bytes.empty)),
      DerWriter.element(0x03_u8, Bytes[0] + DerWriter.sequence(DerWriter.integer(modulus), DerWriter.integer(Bytes[255, 255, 255, 255]))))
    TestCertificateAuthority.build(
      issuer_name: "Nobody", subject_name: "Many", subject_public_key_info: public_key_info,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
        TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
        TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(public_key_info))),
      ],
      not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: signer)
  end

  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"), DerWriter.element(0x05_u8, Bytes.empty))
  names = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice)))
  to_be_signed = DerWriter.sequence(
    DerWriter.context(0, DerWriter.small_integer(2)), DerWriter.integer(Bytes[9]), algorithm, TestCertificateAuthority.name("Many"),
    DerWriter.sequence(TestCertificateAuthority.time(Time.utc - 1.day), TestCertificateAuthority.time(Time.utc + 30.days)),
    TestCertificateAuthority.name("localhost"), TestCertificateAuthority.p256_public_key_info(signer.public_key),
    DerWriter.context(3, DerWriter.sequence(names)))
  signature = Bytes.new(1_024, 0x5a_u8)
  signature[0] = 0_u8
  {Certificates::Certificate.new(DerWriter.sequence(to_be_signed, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))), list_of_authorities}
end

# What one verification costs, written out step by step, so that a spec
# fails when any step stops being charged.
private module ExpectedCost
  def self.leaf(leaf : Certificates::Certificate, presented_bytesize : Int32) : UInt64
    list_of_sizes = leaf.list_of_dns_names.map(&.bytesize) + leaf.subject.list_of_common_names.map(&.size)
    40_u64 * presented_bytesize + list_of_sizes.sum { |bytesize| 400_u64 + 10 * bytesize }
  end

  def self.node(certificate : Certificates::Certificate) : UInt64
    400_u64 + certificate.issuer.encoded.size
  end

  def self.candidate(child : Certificates::Certificate, candidate : Certificates::Certificate) : UInt64
    400_u64 + 2 * (child.encoded.size + candidate.encoded.size)
  end

  # One ECDSA P-256 check.
  def self.signature(signed_bytesize : Int32) : UInt64
    80_000_u64 + 3 * signed_bytesize
  end

  def self.full_path(*path : Certificates::Certificate) : UInt64
    400_u64 + path.sum(&.encoded.size)
  end

  # One check under an 8,192-bit RSA key with a 32-bit exponent of ones:
  # 64 multiplications.
  def self.dearest_signature(signed_bytesize : Int32) : UInt64
    250_000_u64 + 64 * 300 * 8 * 8 + 3 * signed_bytesize
  end

  # Reading a subject of one relative name, and each alternative name.
  def self.name_reading(leaf : Certificates::Certificate, list_of_names : Array(String)) : UInt64
    400_u64 + 25 * leaf.subject.encoded.size + 400 + list_of_names.sum(0_u64) { |name| 400 + 25 * name.bytesize }
  end

  # One CRL looked at for one certificate of a path.
  def self.revocation_list(issuer : Certificates::Certificate) : UInt64
    50_u64 + 400 + issuer.subject_public_key_info.encoded.size
  end
end

describe Beryl::Certificates::ChainVerification do
  describe "#verify" do
    it "verifies a valid leaf issued directly by a trusted root under default limits" do
      authority = TestCertificateAuthority::Authority.new("Default Budget Root")
      leaf = authority.issue.list_of_certificates.first
      identity = Certificates::ServiceIdentity.new("localhost")

      Certificates::ChainVerification.new(authority.trust_store)
        .verify(leaf, identity: identity).size.should eq(2)
    end

    context "at the boundary: path depth limit (RFC 5280 §6.1, CERT-26)" do
      it "verifies 0 and 8 intermediates under the default limit and 2 under a custom limit of 2" do
        identity = Certificates::ServiceIdentity.new("localhost")
        Certificates::ChainVerification::Limits.new.largest_path_depth.should eq(8)
        base = Time.instant
        frozen_clock = -> : Time::Instant { base }

        # 0 intermediates (leaf issued directly by root).
        root0, ints0, leaf0 = build_chain_of_depth(0)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root0]), instant_source: frozen_clock)
          .verify(leaf0, ints0, identity: identity).size.should eq(2)

        # Largest valid under default: 8 intermediates.
        root8, ints8, leaf8 = build_chain_of_depth(8)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root8]), instant_source: frozen_clock)
          .verify(leaf8, ints8, identity: identity).size.should eq(10)

        # Custom fast variant: limit 2 accepts 2 intermediates.
        limits2 = Certificates::ChainVerification::Limits.new(largest_path_depth: 2)
        root2, ints2, leaf2 = build_chain_of_depth(2)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root2]), limits: limits2, instant_source: frozen_clock)
          .verify(leaf2, ints2, identity: identity).size.should eq(4)
      end
    end

    context "just past the boundary: path depth limit (RFC 5280 §6.1, CERT-26)" do
      it "refuses 9 intermediates under default 8 and 3 under limit 2 with exact messages, while raising the cap verifies both chains" do
        identity = Certificates::ServiceIdentity.new("localhost")
        base = Time.instant
        frozen_clock = -> : Time::Instant { base }

        # One step above default: 9 intermediates -> NoTrustedPath with no last failure detail.
        root9, ints9, leaf9 = build_chain_of_depth(9)
        error9 = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root9]), instant_source: frozen_clock)
            .verify(leaf9, ints9, identity: identity)
        end
        error9.reason.should eq(Certificates::FailureReason::NoTrustedPath)
        error9.message.should eq("no path from CN=localhost to a trust anchor passed every check")
        # Same 9-intermediate chain succeeds when the depth cap is raised to 9.
        limits9 = Certificates::ChainVerification::Limits.new(largest_path_depth: 9)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root9]), limits: limits9, instant_source: frozen_clock)
          .verify(leaf9, ints9, identity: identity).size.should eq(11)

        # Custom fast variant: limit 2 refuses 3, while limit 3 verifies the same chain.
        limits2 = Certificates::ChainVerification::Limits.new(largest_path_depth: 2)
        root3, ints3, leaf3 = build_chain_of_depth(3)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root3]), limits: limits2, instant_source: frozen_clock)
            .verify(leaf3, ints3, identity: identity)
        end
        limits3 = Certificates::ChainVerification::Limits.new(largest_path_depth: 3)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root3]), limits: limits3, instant_source: frozen_clock)
          .verify(leaf3, ints3, identity: identity).size.should eq(5)
      end
    end

    context "at the boundary: elapsed-time budget with injectable clock (RFC 5280 §6.1, CERT-28)" do
      it "has no time limit by default, and verifies at 0 elapsed time under a zero limit and at exactly 50 ms under a 50 ms limit" do
        Certificates::ChainVerification::Limits.new.largest_elapsed_time.should eq(Time::Span::MAX)
        timed_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: 50.milliseconds)
        authority = TestCertificateAuthority::Authority.new("Clock Budget Root")
        leaf = authority.issue.list_of_certificates.first
        identity = Certificates::ServiceIdentity.new("localhost")
        base = Time.instant
        frozen_clock = -> : Time::Instant { base }
        zero_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: Time::Span.zero)

        # Smallest valid elapsed duration (0 ns) succeeds under both a 50 ms limit and a zero limit.
        Certificates::ChainVerification.new(authority.trust_store, limits: timed_limits, instant_source: frozen_clock)
          .verify(leaf, identity: identity).size.should eq(2)
        Certificates::ChainVerification.new(authority.trust_store, limits: zero_limits, instant_source: frozen_clock)
          .verify(leaf, identity: identity).size.should eq(2)

        # Exact 50 ms elapsed (not > 50 ms) continues and verifies.
        calls = 0
        at_limit_clock = -> : Time::Instant do
          calls += 1
          calls == 1 ? base : base + 50.milliseconds
        end
        Certificates::ChainVerification.new(authority.trust_store, limits: timed_limits, instant_source: at_limit_clock)
          .verify(leaf, identity: identity).size.should eq(2)
      end
    end

    context "just past the boundary: elapsed-time budget with injectable clock (RFC 5280 §6.1, CERT-28)" do
      it "raises BudgetExceeded at 50 ms + 1 ns and refuses on the initial check under a zero budget" do
        authority = TestCertificateAuthority::Authority.new("Clock Budget Root")
        leaf = authority.issue.list_of_certificates.first
        identity = Certificates::ServiceIdentity.new("localhost")
        base = Time.instant
        zero_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: Time::Span.zero)
        timed_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: 50.milliseconds)

        # 50 ms + 1 ns elapsed -> BudgetExceeded "50.0 ms elapsed".
        over_calls = 0
        over_limit_clock = -> : Time::Instant do
          over_calls += 1
          over_calls == 1 ? base : base + 50.milliseconds + 1.nanosecond
        end
        expect_verification_failed(
          Certificates::FailureReason::BudgetExceeded,
          "path building stopped at its budget: 50.0 ms elapsed",
        ) do
          Certificates::ChainVerification.new(authority.trust_store, limits: timed_limits, instant_source: over_limit_clock)
            .verify(leaf, identity: identity)
        end

        # Zero budget refuses on the initial check_time in PathSearch#find before any candidate or signature check:
        # with an empty TrustStore and no intermediates, signature_verifies? is unreachable.
        zero_calls = 0
        zero_clock = -> : Time::Instant do
          zero_calls += 1
          zero_calls == 1 ? base : base + 1.nanosecond
        end
        expect_verification_failed(
          Certificates::FailureReason::BudgetExceeded,
          "path building stopped at its budget: 0.0 ms elapsed",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([] of Certificates::Certificate), limits: zero_limits, instant_source: zero_clock)
            .verify(leaf, identity: identity)
        end
        zero_calls.should eq(2)
      end
    end

    context "at the boundary: work budget (RFC 5280 §6.1, #296)" do
      it "defaults to 50,000,000 units and verifies a chain at the exact number of units it needs" do
        Certificates::ChainVerification::Limits.new.largest_work_unit_count.should eq(50_000_000_u64)
        root, intermediates, leaf = build_chain_of_depth(2)
        store = Certificates::TrustStore.new([root])
        identity = Certificates::ServiceIdentity.new("localhost")
        is_enough = ->(unit_count : UInt64) : Bool do
          limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: unit_count)
          Certificates::ChainVerification.new(store, limits: limits).verify(leaf, intermediates, identity: identity)
          true
      rescue error : Certificates::VerificationFailed
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
        false
        end

        needed = (1_u64..50_000_000_u64).bsearch { |unit_count| is_enough.call(unit_count) }.not_nil!

        is_enough.call(needed).should be_true
        is_enough.call(needed - 1).should be_false
        # Room for the largest real chains: three signature checks are a
        # small part of the default.
        needed.should be < 5_000_000
      end

      it "trusts a valid chain when the process waits 10 seconds between any two steps" do
        root, intermediates, leaf = build_chain_of_depth(8)
        now = Time.instant
        stalling_clock = -> : Time::Instant { now += 10.seconds }

        Certificates::ChainVerification.new(Certificates::TrustStore.new([root]), instant_source: stalling_clock)
          .verify(leaf, intermediates, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(10)
      end

      it "does not charge the first check of a CRL the caller hands in, whatever its size" do
        root_key = V1::P256::PrivateKey.generate
        root = build_budget_ca(common_name: "CRL Budget Root", issuer_name: "CRL Budget Root", subject_key: root_key, issuer_key: root_key, include_aki: false)
        leaf = build_budget_leaf(issuer_name: "CRL Budget Root", issuer_key: root_key)
        revocation_list = build_revocation_list("CRL Budget Root", root_key, 2_000)
        # Below the 400,000 units that a second check of 2,000 entries costs.
        limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: 200_000_u64)

        Certificates::ChainVerification.new(Certificates::TrustStore.new([root]), limits: limits)
          .verify(leaf, list_of_revocation_lists: [revocation_list]).size.should eq(2)
      end
    end

    context "at the boundary: the units of each step (#296)" do
      it "verifies a leaf under a root at exactly the sum of its steps, and refuses it one unit below" do
        root, _, leaf = build_chain_of_depth(0)
        cost = ExpectedCost.leaf(leaf, leaf.encoded.size) + ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, root) +
               ExpectedCost.signature(leaf.to_be_signed.size) + ExpectedCost.full_path(leaf, root)
        store = Certificates::TrustStore.new([root])

        Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost)).verify(leaf).size.should eq(2)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost - 1)).verify(leaf)
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
      end

      it "adds the steps of an intermediate, its anchor search first" do
        root, intermediates, leaf = build_chain_of_depth(1)
        intermediate = intermediates.first
        cost = ExpectedCost.leaf(leaf, leaf.encoded.size + intermediate.encoded.size) +
               ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, intermediate) + ExpectedCost.signature(leaf.to_be_signed.size) +
               ExpectedCost.node(intermediate) + ExpectedCost.candidate(intermediate, root) + ExpectedCost.signature(intermediate.to_be_signed.size) +
               ExpectedCost.full_path(leaf, intermediate, root)
        store = Certificates::TrustStore.new([root])

        Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost)).verify(leaf, intermediates).size.should eq(3)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost - 1)).verify(leaf, intermediates)
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
      end

      it "adds the constraints of the root and one look at each name" do
        root_key = V1::P256::PrivateKey.generate
        subtree = DerWriter.sequence(DerWriter.element(0x82_u8, "bad.test".to_slice))
        root = build_ca_certificate(common_name: "Constrained", issuer_name: "Constrained", subject_key: root_key, issuer_key: root_key, is_self_signed: true,
          name_constraints_value: DerWriter.element(0x30_u8, DerWriter.element(0xa1_u8, subtree)))
        leaf = build_budget_leaf(issuer_name: "Constrained", issuer_key: root_key)
        cost = ExpectedCost.leaf(leaf, leaf.encoded.size) + ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, root) +
               ExpectedCost.signature(leaf.to_be_signed.size) + ExpectedCost.full_path(leaf, root) +
               100 + (400 + 25 * 8) + (400 + 25 * leaf.subject.encoded.size + 400) + (400 + 25 * 9) + 2 * 10 + (60 + 2)
        store = Certificates::TrustStore.new([root])

        Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost)).verify(leaf).size.should eq(2)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost - 1)).verify(leaf)
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
      end

      it "adds a step and a search of the entries for a CRL" do
        root_key = V1::P256::PrivateKey.generate
        root = build_budget_ca(common_name: "CRL Cost", issuer_name: "CRL Cost", subject_key: root_key, issuer_key: root_key, include_aki: false)
        leaf = build_budget_leaf(issuer_name: "CRL Cost", issuer_key: root_key)
        revocation_list = build_revocation_list("CRL Cost", root_key, 300)
        cost = ExpectedCost.leaf(leaf, leaf.encoded.size) + ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, root) +
               ExpectedCost.signature(leaf.to_be_signed.size) + ExpectedCost.full_path(leaf, root) +
               ExpectedCost.revocation_list(root) + 300 * 8
        store = Certificates::TrustStore.new([root])

        Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost))
          .verify(leaf, list_of_revocation_lists: [revocation_list]).size.should eq(2)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost - 1))
            .verify(leaf, list_of_revocation_lists: [revocation_list])
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
      end
    end

    context "just past the boundary: hostile shapes that end within the budget or at it (#296)" do
      it "puts one failure into words, not one for each of thousands of candidates" do
        keys = Array.new(6) { V1::P256::PrivateKey.generate }
        intermediates = (0...4).flat_map do |layer|
          Array.new(4) { build_budget_ca(common_name: "Layer #{layer}", issuer_name: layer == 3 ? "\u0001" * 169 : "Layer #{layer + 1}", subject_key: keys[layer], issuer_key: keys[layer + 1]) }
        end
        # Without a subject key identifier no candidate of this layer is allowed.
        intermediates += Array.new(20) do
          build_budget_ca(common_name: "\u0001" * 169, issuer_name: "Nobody", subject_key: keys[4], issuer_key: keys[5], include_ski: false)
        end
        leaf = build_budget_leaf(issuer_name: "Layer 0", issuer_key: keys[0])
        store = TestCertificateAuthority::Authority.new("Unrelated Root").trust_store

        error = expect_raises(Certificates::VerificationFailed) { Certificates::ChainVerification.new(store).verify(leaf, intermediates) }
        error.reason.should eq(Certificates::FailureReason::NoTrustedPath)
        error.message.to_s.should contain("the intermediate CN=#{"\\01" * 169}: ")
      end

      it "reports the last refusal, whether of a candidate or of a whole path" do
        issuer_key, other_key, root_key = V1::P256::PrivateKey.generate, V1::P256::PrivateKey.generate, V1::P256::PrivateKey.generate
        leaf = build_budget_leaf(issuer_name: "Two", issuer_key: issuer_key)
        without_identifier = build_budget_ca(common_name: "Two", issuer_name: "Nobody", subject_key: issuer_key, issuer_key: root_key, include_ski: false)
        with_other_key = build_budget_ca(common_name: "Two", issuer_name: "Nobody", subject_key: other_key, issuer_key: root_key)
        prefix = "no path from CN=localhost to a trust anchor passed every check: "

        # A candidate without a key identifier is tried before one with another.
        expect_verification_failed(Certificates::FailureReason::NoTrustedPath, "#{prefix}the signature of CN=localhost does not verify under the key of CN=Two") do
          Certificates::ChainVerification.new(TestCertificateAuthority::Authority.new("Unrelated Root").trust_store).verify(leaf, [with_other_key, without_identifier])
        end

        # The anchor "Two" is refused first, then the path through the intermediate.
        root = build_budget_ca(common_name: "Last Root", issuer_name: "Last Root", subject_key: root_key, issuer_key: root_key, include_aki: false)
        anchor = build_budget_ca(common_name: "Two", issuer_name: "Two", subject_key: other_key, issuer_key: other_key, include_aki: false)
        intermediate = build_budget_ca(common_name: "Two", issuer_name: "Last Root", subject_key: issuer_key, issuer_key: root_key)
        expect_verification_failed(Certificates::FailureReason::NoTrustedPath, "#{prefix}the path has 1 intermediates; at most 0 were allowed") do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root, anchor])).verify(leaf, [intermediate], largest_intermediate_count: 0)
        end
      end

      it "stops the dearest chain known, 45 RSA-8192 candidates, at the last signature check the budget holds" do
        leaf, list_of_authorities = build_rsa_candidates(45)
        store = TestCertificateAuthority::Authority.new("Unrelated Root").trust_store
        spent = ExpectedCost.leaf(leaf, leaf.encoded.size + list_of_authorities.sum(&.encoded.size)) + ExpectedCost.node(leaf)
        next_step = 0_u64
        list_of_steps = list_of_authorities.flat_map { |authority| [ExpectedCost.candidate(leaf, authority), ExpectedCost.dearest_signature(leaf.to_be_signed.size)] }
        list_of_steps.each do |step|
          next_step = step
          break if spent + step > 50_000_000
          spent += step
        end

        expect_verification_failed(
          Certificates::FailureReason::BudgetExceeded,
          "path building stopped at its budget: #{spent} of 50000000 work units used, and the next step needs #{next_step}",
        ) { Certificates::ChainVerification.new(store).verify(leaf, list_of_authorities) }
      end

      it "compares 90 URIs at a host of 127 labels with 2,600 constraints for exactly the sum of its steps" do
        root_key = V1::P256::PrivateKey.generate
        subtree = DerWriter.sequence(DerWriter.element(0x86_u8, "b".to_slice))
        root = build_ca_certificate(common_name: "Labels", issuer_name: "Labels", subject_key: root_key, issuer_key: root_key, is_self_signed: true,
          name_constraints_value: DerWriter.element(0x30_u8, DerWriter.element(0xa1_u8, DerWriter.concat(Array.new(2_600) { subtree }))))
        list_of_uris = Array.new(90) { "h://" + (["a"] * 127).join('.') }
        names = DerWriter.concat(list_of_uris.map { |uri| DerWriter.element(0x86_u8, uri.to_slice) })
        leaf = build_leaf_certificate(issuer_name: "Labels", issuer_key: root_key, san_extension: TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.element(0x30_u8, names)))
        cost = ExpectedCost.leaf(leaf, leaf.encoded.size) + ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, root) +
               ExpectedCost.signature(leaf.to_be_signed.size) + ExpectedCost.full_path(leaf, root) +
               100 + 2_600 * (400 + 25) + ExpectedCost.name_reading(leaf, list_of_uris) + 91 * 10 + 90 * 2_600 * 60
        store = Certificates::TrustStore.new([root])

        Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost)).verify(leaf).size.should eq(2)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: cost - 1)).verify(leaf)
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
      end

      it "reads 2,000 names once and decides them once on four paths, for exactly the sum of its steps" do
        keys = Array.new(3) { V1::P256::PrivateKey.generate }
        subtree = DerWriter.sequence(DerWriter.element(0x82_u8, "refused.test".to_slice))
        root = build_ca_certificate(common_name: "Layer 2", issuer_name: "Layer 2", subject_key: keys[2], issuer_key: keys[2], is_self_signed: true,
          name_constraints_value: DerWriter.element(0x30_u8, DerWriter.element(0xa1_u8, subtree)))
        lower, upper = {0, 1}.map do |layer|
          Array.new(2) { build_budget_ca(common_name: "Layer #{layer}", issuer_name: "Layer #{layer + 1}", subject_key: keys[layer], issuer_key: keys[layer + 1]) }
        end
        names = DerWriter.concat(Array.new(2_000) { DerWriter.element(0x86_u8, Bytes.empty) } + [DerWriter.element(0x82_u8, "a.refused.test".to_slice)])
        leaf = build_leaf_certificate(issuer_name: "Layer 0", issuer_key: keys[0], san_extension: TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.element(0x30_u8, names)))
        list_of_authorities = lower + upper

        cost = ExpectedCost.leaf(leaf, leaf.encoded.size + list_of_authorities.sum(&.encoded.size)) + ExpectedCost.node(leaf)
        cost += ([leaf] + list_of_authorities).sum { |certificate| ExpectedCost.signature(certificate.to_be_signed.size) }
        lower.each do |low|
          cost += ExpectedCost.candidate(leaf, low) + ExpectedCost.node(low)
          upper.each do |high|
            cost += ExpectedCost.candidate(low, high) + ExpectedCost.node(high) + ExpectedCost.candidate(high, root) + ExpectedCost.full_path(leaf, low, high, root) + 100
          end
        end
        cost += (400 + 25 * 12) + ExpectedCost.name_reading(leaf, [""] * 2_000 + ["a.refused.test"]) + 2_002 * 10 + (60 + 12 // 4) + 20_000
        store = Certificates::TrustStore.new([root])

        { {cost, Certificates::FailureReason::NoTrustedPath}, {cost - 1, Certificates::FailureReason::BudgetExceeded} }.each do |unit_count, reason|
          error = expect_raises(Certificates::VerificationFailed) do
            Certificates::ChainVerification.new(store, limits: Certificates::ChainVerification::Limits.new(largest_work_unit_count: unit_count)).verify(leaf, list_of_authorities)
          end
          error.reason.should eq(reason)
        end
      end
    end

    context "just past the boundary: work budget (RFC 5280 §6.1, #296)" do
      it "counts from the first presented byte, before any check of the leaf" do
        root, _, leaf = build_chain_of_depth(0)
        reading_cost = leaf.encoded.size.to_u64 * 40
        store = Certificates::TrustStore.new([root])
        expired_time = Time.utc + 400.days

        limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: reading_cost - 1)
        expect_verification_failed(
          Certificates::FailureReason::BudgetExceeded,
          "path building stopped at its budget: 0 of #{reading_cost - 1} work units used, and the next step needs #{reading_cost}",
        ) { Certificates::ChainVerification.new(store, limits: limits).verify(leaf, time: expired_time) }

        # With room for the leaf's own names as well, the check gets to its dates.
        list_of_name_sizes = leaf.list_of_dns_names.map(&.bytesize) + leaf.subject.list_of_common_names.map(&.size)
        names_cost = list_of_name_sizes.sum(0_u64) { |bytesize| 400 + 10 * bytesize }
        limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: reading_cost + names_cost)
        error = expect_raises(Certificates::VerificationFailed) { Certificates::ChainVerification.new(store, limits: limits).verify(leaf, time: expired_time) }
        error.reason.should eq(Certificates::FailureReason::LeafExpiredOrNotYetValid)
      end

      it "checks one long mailbox name against many constraints once, not on each of 64 paths" do
        root_key = V1::P256::PrivateKey.generate
        list_of_keys = Array.new(3) { V1::P256::PrivateKey.generate }
        subtrees = Array.new(1_000) { |index| DerWriter.sequence(DerWriter.element(0x81_u8, "c#{index}.test".to_slice)) }
        # The leaf's dNSName is excluded too, so that no path is accepted.
        subtrees << DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice))
        constraints = DerWriter.element(0x30_u8, DerWriter.element(0xa1_u8, DerWriter.concat(subtrees)))
        root = build_ca_certificate(common_name: "Layer 3", issuer_name: "Layer 3", subject_key: root_key, issuer_key: root_key,
          is_self_signed: true, name_constraints_value: constraints)
        keys = list_of_keys + [root_key]
        intermediates = (0...3).flat_map do |layer|
          Array.new(4) { build_budget_ca(common_name: "Layer #{layer}", issuer_name: "Layer #{layer + 1}", subject_key: keys[layer], issuer_key: keys[layer + 1]) }
        end
        names = DerWriter.sequence(DerWriter.element(0x81_u8, ("m" * 20_000 + "@mail.test").to_slice), DerWriter.element(0x82_u8, "a.example.com".to_slice))
        leaf = build_leaf_certificate(issuer_name: "Layer 0", issuer_key: keys[0], san_extension: TestCertificateAuthority.extension("2.5.29.17", false, names))

        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, intermediates)
        end
        error.reason.should eq(Certificates::FailureReason::NoTrustedPath)
        error.message.to_s.should contain(%(the DomainName "a.example.com" is excluded by the name constraints))
      end

      it "raises BudgetExceeded for a budget of 0 units, naming the units the next step needs" do
        root, intermediates, leaf = build_chain_of_depth(0)
        limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: 0_u64)
        expect_verification_failed(
          Certificates::FailureReason::BudgetExceeded,
          "path building stopped at its budget: 0 of 0 work units used, and the next step needs #{leaf.encoded.size * 40}",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root]), limits: limits).verify(leaf, intermediates)
        end
      end

      it "raises BudgetExceeded for 5 copies of each of 8 layers, 390,625 paths, on a clock that stands still" do
        leaf, intermediates = build_layered_chain(8, 5)
        frozen_instant = Time.instant
        store = TestCertificateAuthority::Authority.new("Unrelated Root").trust_store

        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store, instant_source: -> : Time::Instant { frozen_instant }).verify(leaf, intermediates)
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
        error.message.to_s.should match(/\Apath building stopped at its budget: 49\d{6} of 50000000 work units used, and the next step needs \d+\z/)
      end

      it "charges a CRL that the chain makes it check again under another key" do
        root_key = V1::P256::PrivateKey.generate
        issuer_key = V1::P256::PrivateKey.generate
        # Two authorities of one name and two keys; the CRL is the lower one's.
        root = build_budget_ca(common_name: "CRL Twin", issuer_name: "CRL Twin", subject_key: root_key, issuer_key: root_key, include_aki: false)
        intermediate = build_budget_ca(common_name: "CRL Twin", issuer_name: "CRL Twin", subject_key: issuer_key, issuer_key: root_key)
        leaf = build_budget_leaf(issuer_name: "CRL Twin", issuer_key: issuer_key)
        revocation_list = build_revocation_list("CRL Twin", issuer_key, 2_000)
        store = Certificates::TrustStore.new([root])

        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(store).verify(leaf, [intermediate], list_of_revocation_lists: [revocation_list])
        end
        error.reason.should eq(Certificates::FailureReason::Revoked)

        cost = ExpectedCost.leaf(leaf, leaf.encoded.size + intermediate.encoded.size) +
               ExpectedCost.node(leaf) + ExpectedCost.candidate(leaf, root) + ExpectedCost.signature(leaf.to_be_signed.size) +
               ExpectedCost.candidate(leaf, intermediate) + ExpectedCost.signature(leaf.to_be_signed.size) +
               ExpectedCost.node(intermediate) + ExpectedCost.candidate(intermediate, root) + ExpectedCost.signature(intermediate.to_be_signed.size) +
               ExpectedCost.full_path(leaf, intermediate, root) +
               ExpectedCost.revocation_list(intermediate) + 2_000 * 8 +
               ExpectedCost.revocation_list(root) + ExpectedCost.signature(revocation_list.to_be_signed.size) + 2_000 * 200 +
               ExpectedCost.candidate(intermediate, intermediate)
        { {cost, Certificates::FailureReason::Revoked}, {cost - 1, Certificates::FailureReason::BudgetExceeded} }.each do |unit_count, reason|
          limits = Certificates::ChainVerification::Limits.new(largest_work_unit_count: unit_count)
          error = expect_raises(Certificates::VerificationFailed) do
            Certificates::ChainVerification.new(store, limits: limits).verify(leaf, [intermediate], list_of_revocation_lists: [revocation_list])
          end
          error.reason.should eq(reason)
        end
      end
    end

    context "at the boundary: presented certificate count and bytesize limits (RFC 5280 §6.1, CERT-29, CERT-30)" do
      it "accepts 1 and 64 presented certificates and exact bytesize S" do
        defaults = Certificates::ChainVerification::Limits.new
        defaults.largest_presented_certificate_count.should eq(64)
        defaults.largest_presented_bytesize.should eq(65_536)

        authority = TestCertificateAuthority::Authority.new("Presented Limits Root")
        leaf = authority.issue.list_of_certificates.first
        identity = Certificates::ServiceIdentity.new("localhost")
        filler = build_budget_ca(common_name: "Filler", issuer_name: authority.common_name,
          subject_key: V1::P256::PrivateKey.generate, issuer_key: authority.private_key)

        # Smallest valid: 1 certificate (leaf alone).
        Certificates::ChainVerification.new(authority.trust_store).verify(leaf, identity: identity).size.should eq(2)

        # Largest valid count: leaf + 63 intermediates = 64 certificates (fits within default 65,536 bytes).
        sixty_three = Array(Certificates::Certificate).new(63, filler)
        (leaf.encoded.size + sixty_three.sum(&.encoded.size)).should be <= 65_536
        Certificates::ChainVerification.new(authority.trust_store)
          .verify(leaf, sixty_three, identity: identity).size.should eq(2)

        # Presented bytesize edge: exact size S accepted.
        exact_size = leaf.encoded.size + filler.encoded.size
        exact_limits = Certificates::ChainVerification::Limits.new(largest_presented_bytesize: exact_size)
        Certificates::ChainVerification.new(authority.trust_store, limits: exact_limits)
          .verify(leaf, [filler], identity: identity).size.should eq(2)
      end
    end

    context "just past the boundary: presented certificate count and bytesize limits (RFC 5280 §6.1, CERT-29, CERT-30)" do
      it "refuses 65 presented certificates and bytesize S - 1 with exact TooManyCertificates messages" do
        authority = TestCertificateAuthority::Authority.new("Presented Limits Root")
        leaf = authority.issue.list_of_certificates.first
        identity = Certificates::ServiceIdentity.new("localhost")
        filler = build_budget_ca(common_name: "Filler", issuer_name: authority.common_name,
          subject_key: V1::P256::PrivateKey.generate, issuer_key: authority.private_key)

        # One step above count: leaf + 64 intermediates = 65 certificates -> TooManyCertificates.
        sixty_four = Array(Certificates::Certificate).new(64, filler)
        total_65_bytes = leaf.encoded.size + sixty_four.sum(&.encoded.size)
        expect_verification_failed(
          Certificates::FailureReason::TooManyCertificates,
          "65 certificates of #{total_65_bytes} bytes were presented; the limits are 64 and 65536",
        ) do
          Certificates::ChainVerification.new(authority.trust_store).verify(leaf, sixty_four, identity: identity)
        end

        # One byte below presented bytesize: S - 1 refused with TooManyCertificates.
        exact_size = leaf.encoded.size + filler.encoded.size
        short_limits = Certificates::ChainVerification::Limits.new(largest_presented_bytesize: exact_size - 1)
        expect_verification_failed(
          Certificates::FailureReason::TooManyCertificates,
          "2 certificates of #{exact_size} bytes were presented; the limits are 64 and #{exact_size - 1}",
        ) do
          Certificates::ChainVerification.new(authority.trust_store, limits: short_limits)
            .verify(leaf, [filler], identity: identity)
        end
      end
    end

    context "at the boundary: caller's largest_intermediate_count bound (RFC 5280 §6.1.1, CERT-31)" do
      it "accepts 0 intermediates under limit 0 and 1 intermediate under limit 1" do
        identity = Certificates::ServiceIdentity.new("localhost")

        root0, ints0, leaf0 = build_chain_of_depth(0)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root0]))
          .verify(leaf0, ints0, identity: identity, largest_intermediate_count: 0).size.should eq(2)

        root1, ints1, leaf1 = build_chain_of_depth(1)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root1]))
          .verify(leaf1, ints1, identity: identity, largest_intermediate_count: 1).size.should eq(3)
      end
    end

    context "just past the boundary: caller's largest_intermediate_count bound (RFC 5280 §6.1.1, CERT-31)" do
      it "refuses 1 intermediate under limit 0 and 2 intermediates under limit 1 with exact messages" do
        identity = Certificates::ServiceIdentity.new("localhost")

        root1, ints1, leaf1 = build_chain_of_depth(1)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check: the path has 1 intermediates; at most 0 were allowed",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root1]))
            .verify(leaf1, ints1, identity: identity, largest_intermediate_count: 0)
        end

        root2, ints2, leaf2 = build_chain_of_depth(2)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check: the path has 2 intermediates; at most 1 were allowed",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root2]))
            .verify(leaf2, ints2, identity: identity, largest_intermediate_count: 1)
        end
      end
    end
  end
end

describe Beryl::Certificates::ChainVerification do
  describe "#verify" do
    it "verifies a valid RFC 5280 v3 leaf certificate issued by a trusted root" do
      authority = TestCertificateAuthority::Authority.new("Profile Golden Root")
      leaf = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key)
      verifier = Certificates::ChainVerification.new(authority.trust_store)
      verifier.verify(leaf, identity: Certificates::ServiceIdentity.new("localhost")).size.should eq(2)
    end

    context "at the boundary: certificate serial number limits (RFC 5280 §4.1.2.2, CERT-16)" do
      it "accepts 1-octet and 20-octet positive serial numbers (with leading 0x00 sign byte)" do
        authority = TestCertificateAuthority::Authority.new("Serial Test Root")
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        smallest = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x01])
        verifier.verify(smallest, identity: identity).size.should eq(2)

        largest_serial = Bytes[0x00] + Bytes.new(20, 0xFF_u8)
        largest = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: largest_serial)
        verifier.verify(largest, identity: identity).size.should eq(2)
      end
    end

    context "just past the boundary: certificate serial number limits (RFC 5280 §4.1.2.2, CERT-16)" do
      it "refuses zero, negative, and 21-octet serial numbers with exact LeafProfileViolation messages" do
        authority = TestCertificateAuthority::Authority.new("Serial Test Root")
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        zero = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x00])
        zero_error = expect_raises(Certificates::VerificationFailed) { verifier.verify(zero, identity: identity) }
        zero_error.reason.should eq(Certificates::FailureReason::LeafProfileViolation)
        zero_error.message.should eq("the leaf CN=localhost: a serial number of zero")

        negative = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: Bytes[0x80])
        expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, "the leaf CN=localhost: a negative serial number") do
          verifier.verify(negative, identity: identity)
        end

        too_long_serial = Bytes[0x01] + Bytes.new(20, 0x00_u8)
        too_long = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key, raw_serial_bytes: too_long_serial)
        expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, "the leaf CN=localhost: a serial number longer than 20 bytes") do
          verifier.verify(too_long, identity: identity)
        end
      end
    end

    context "at the boundary: certificate validity window inclusive edges (RFC 5280 §4.1.2.5, CERT-17)" do
      it "accepts notBefore, notAfter, and notAfter + 0.5 s in ChainVerification and forwards the injected clock in WebPkiVerifier" do
        authority = TestCertificateAuthority::Authority.new("Validity Test Root")
        now = Time.unix(Time.utc.to_unix)
        not_before = now + 1.hour
        not_after = now + 2.hours
        leaf = build_leaf_certificate(
          issuer_name: authority.common_name, issuer_key: authority.private_key,
          not_before: not_before, not_after: not_after,
        )
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        verifier.verify(leaf, identity: identity, time: not_before).size.should eq(2)
        verifier.verify(leaf, identity: identity, time: not_after).size.should eq(2)
        verifier.verify(leaf, identity: identity, time: not_after + 500.milliseconds).size.should eq(2)

        # In-window future time proves WebPkiVerifier forwards its injected clock rather than falling back to system time.
        [not_before, not_after].each do |in_window_time|
          tls_verifier = TLS::WebPkiVerifier.new(authority.trust_store, time_source: -> { in_window_time })
          tls_verifier.verify_chain([leaf], "localhost").should be_nil
        end
      end
    end

    context "just past the boundary: certificate validity window inclusive edges (RFC 5280 §4.1.2.5, CERT-17)" do
      it "refuses notBefore - 1 s and notAfter + 1 s with LeafExpiredOrNotYetValid and certificate_expired" do
        authority = TestCertificateAuthority::Authority.new("Validity Test Root")
        now = Time.unix(Time.utc.to_unix)
        not_before = now + 1.hour
        not_after = now + 2.hours
        leaf = build_leaf_certificate(
          issuer_name: authority.common_name, issuer_key: authority.private_key,
          not_before: not_before, not_after: not_after,
        )
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        [not_before - 1.second, not_after + 1.second].each do |outside_time|
          expect_verification_failed(
            Certificates::FailureReason::LeafExpiredOrNotYetValid,
            "the leaf CN=localhost is not valid at #{outside_time} (#{leaf.not_before} to #{leaf.not_after})",
          ) do
            verifier.verify(leaf, identity: identity, time: outside_time)
          end

          tls_verifier = TLS::WebPkiVerifier.new(authority.trust_store, time_source: -> { outside_time })
          error = expect_raises(TLS::CertificateRejected) { tls_verifier.verify_chain([leaf], "localhost") }
          error.alert_description.should eq(TLS::AlertDescription::CertificateExpired)
          error.message.should eq("the certificate chain did not verify: the leaf CN=localhost is not valid at #{outside_time} (#{leaf.not_before} to #{leaf.not_after})")
        end
      end
    end

    context "at the boundary: basicConstraints pathLenConstraint limits (RFC 5280 §4.2.1.9, CERT-20)" do
      it "accepts 0 intermediates under pathLen 0 and 1 intermediate under pathLen 1" do
        identity = Certificates::ServiceIdentity.new("localhost")

        root0_key = V1::P256::PrivateKey.generate
        root0 = build_ca_certificate(common_name: "Root PathLen 0", issuer_name: "Root PathLen 0",
          subject_key: root0_key, issuer_key: root0_key, path_length: 0, is_self_signed: true)
        leaf0 = build_leaf_certificate(issuer_name: "Root PathLen 0", issuer_key: root0_key)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root0])).verify(leaf0, identity: identity).size.should eq(2)

        root1_key = V1::P256::PrivateKey.generate
        root1 = build_ca_certificate(common_name: "Root PathLen 1", issuer_name: "Root PathLen 1",
          subject_key: root1_key, issuer_key: root1_key, path_length: 1, is_self_signed: true)
        int1_key = V1::P256::PrivateKey.generate
        int1 = build_ca_certificate(common_name: "Int 1", issuer_name: "Root PathLen 1",
          subject_key: int1_key, issuer_key: root1_key)
        leaf1 = build_leaf_certificate(issuer_name: "Int 1", issuer_key: int1_key)
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root1])).verify(leaf1, [int1], identity: identity).size.should eq(3)
      end
    end

    context "just past the boundary: basicConstraints pathLenConstraint limits (RFC 5280 §4.2.1.9, CERT-20)" do
      it "refuses 1 intermediate under pathLen 0, 2 under pathLen 1, and negative pathLen at parse" do
        identity = Certificates::ServiceIdentity.new("localhost")

        root0_key = V1::P256::PrivateKey.generate
        root0 = build_ca_certificate(common_name: "Root PathLen 0", issuer_name: "Root PathLen 0",
          subject_key: root0_key, issuer_key: root0_key, path_length: 0, is_self_signed: true)
        int0_key = V1::P256::PrivateKey.generate
        int0 = build_ca_certificate(common_name: "Int Below 0", issuer_name: "Root PathLen 0",
          subject_key: int0_key, issuer_key: root0_key)
        leaf_below_int0 = build_leaf_certificate(issuer_name: "Int Below 0", issuer_key: int0_key)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check: CN=Root PathLen 0 allows 0 intermediates below it, the path has 1",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root0])).verify(leaf_below_int0, [int0], identity: identity)
        end

        root1_key = V1::P256::PrivateKey.generate
        root1 = build_ca_certificate(common_name: "Root PathLen 1", issuer_name: "Root PathLen 1",
          subject_key: root1_key, issuer_key: root1_key, path_length: 1, is_self_signed: true)
        int1_key = V1::P256::PrivateKey.generate
        int1 = build_ca_certificate(common_name: "Int 1", issuer_name: "Root PathLen 1",
          subject_key: int1_key, issuer_key: root1_key)
        int2_key = V1::P256::PrivateKey.generate
        int2 = build_ca_certificate(common_name: "Int 2", issuer_name: "Int 1",
          subject_key: int2_key, issuer_key: int1_key)
        leaf2 = build_leaf_certificate(issuer_name: "Int 2", issuer_key: int2_key)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check: CN=Root PathLen 1 allows 1 intermediates below it, the path has 2",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root1])).verify(leaf2, [int2, int1], identity: identity)
        end

        neg_bc = DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]), DerWriter.element(0x02_u8, Bytes[0xFF]))
        neg_der = build_custom_certificate(
          issuer_name: "Neg Root", subject_name: "Neg Root",
          subject_public_key_info: TestCertificateAuthority.p256_public_key_info(root0_key.public_key),
          signer: root0_key,
          extensions_element: DerWriter.context(3, DerWriter.sequence(TestCertificateAuthority.extension("2.5.29.19", true, neg_bc))),
        )
        neg_error = expect_raises(Certificates::MalformedCertificate) { Certificates::Certificate.new(neg_der) }
        neg_error.message.should eq("the certificate is malformed: a negative path length constraint (at byte 0)")
      end
    end

    context "at the boundary: extendedKeyUsage and subjectAltName non-empty limits (RFC 5280 §4.2.1.6, §4.2.1.12, CERT-22, CERT-23)" do
      it "accepts 1 EKU purpose and 1 SAN dNSName" do
        authority = TestCertificateAuthority::Authority.new("EKU SAN Test Root")
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        valid_leaf = build_leaf_certificate(issuer_name: authority.common_name, issuer_key: authority.private_key)
        verifier.verify(valid_leaf, identity: identity).size.should eq(2)
      end
    end

    context "just past the boundary: extendedKeyUsage and subjectAltName non-empty limits (RFC 5280 §4.2.1.6, §4.2.1.12, CERT-22, CERT-23)" do
      it "refuses empty EKU, empty SAN, and missing SAN with exact LeafProfileViolation messages" do
        authority = TestCertificateAuthority::Authority.new("EKU SAN Test Root")
        verifier = Certificates::ChainVerification.new(authority.trust_store)
        identity = Certificates::ServiceIdentity.new("localhost")

        empty_eku = build_leaf_certificate(
          issuer_name: authority.common_name, issuer_key: authority.private_key,
          eku_extension: TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.element(0x30_u8, Bytes.empty)),
        )
        expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, "the leaf CN=localhost: an extended key usage extension with no purpose") do
          verifier.verify(empty_eku, identity: identity)
        end

        empty_san = build_leaf_certificate(
          issuer_name: authority.common_name, issuer_key: authority.private_key,
          san_extension: TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.element(0x30_u8, Bytes.empty)),
        )
        expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, "the leaf CN=localhost: a subject alternative name extension with no name") do
          verifier.verify(empty_san, identity: identity)
        end

        no_san = build_leaf_certificate(
          issuer_name: authority.common_name, issuer_key: authority.private_key,
          san_extension: nil,
        )
        expect_verification_failed(Certificates::FailureReason::LeafProfileViolation, "the leaf CN=localhost: no subject alternative name") do
          verifier.verify(no_san, identity: identity)
        end
      end
    end

    context "at the boundary: iPAddress name constraint length and mask limits (RFC 5280 §4.2.1.10, CERT-24)" do
      it "accepts 8-byte IPv4 and 32-byte IPv6 contiguous masks" do
        build_ip_nc = ->(ip_constraint : Bytes) : Bytes do
          subtree = DerWriter.sequence(DerWriter.element(0x87_u8, ip_constraint))
          DerWriter.sequence(DerWriter.context(0, subtree))
        end

        ipv4_constraint = Bytes[127, 0, 0, 0, 255, 0, 0, 0]
        ipv6_constraint = Bytes.new(15, 0_u8) + Bytes[1] + Bytes.new(16, 0xFF_u8)
        [
          {ipv4_constraint, Bytes[127, 0, 0, 1], "127.0.0.1"},
          {ipv6_constraint, Bytes.new(15, 0_u8) + Bytes[1], "::1"},
        ].each do |constraint, leaf_ip, ref_text|
          root_key = V1::P256::PrivateKey.generate
          root = build_ca_certificate(common_name: "NC Root", issuer_name: "NC Root",
            subject_key: root_key, issuer_key: root_key, name_constraints_value: build_ip_nc.call(constraint), is_self_signed: true)
          san = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x87_u8, leaf_ip)))
          leaf = build_leaf_certificate(issuer_name: "NC Root", issuer_key: root_key, san_extension: san)
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root]))
            .verify(leaf, identity: Certificates::ServiceIdentity.new(ref_text)).size.should eq(2)
        end
      end
    end

    context "just past the boundary: iPAddress name constraint length and mask limits (RFC 5280 §4.2.1.10, CERT-24)" do
      it "refuses 7, 9, 31, and 33-byte iPAddress constraints and non-contiguous masks with exact messages" do
        build_ip_nc = ->(ip_constraint : Bytes) : Bytes do
          subtree = DerWriter.sequence(DerWriter.element(0x87_u8, ip_constraint))
          DerWriter.sequence(DerWriter.context(0, subtree))
        end

        [7, 9, 31, 33].each do |bad_len|
          root_key = V1::P256::PrivateKey.generate
          root = build_ca_certificate(common_name: "Bad NC Root #{bad_len}", issuer_name: "Bad NC Root #{bad_len}",
            subject_key: root_key, issuer_key: root_key,
            name_constraints_value: build_ip_nc.call(Bytes.new(bad_len, 0xFF_u8)), is_self_signed: true)
          leaf = build_leaf_certificate(issuer_name: "Bad NC Root #{bad_len}", issuer_key: root_key)
          expect_verification_failed(
            Certificates::FailureReason::NoTrustedPath,
            "no path from CN=localhost to a trust anchor passed every check: the anchor CN=Bad NC Root #{bad_len}: an iPAddress constraint of #{bad_len} bytes",
          ) do
            Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost"))
          end
        end

        non_contiguous = Bytes[127, 0, 0, 0, 255, 0, 255, 0]
        root_key = V1::P256::PrivateKey.generate
        root = build_ca_certificate(common_name: "Bad Mask Root", issuer_name: "Bad Mask Root",
          subject_key: root_key, issuer_key: root_key,
          name_constraints_value: build_ip_nc.call(non_contiguous), is_self_signed: true)
        leaf = build_leaf_certificate(issuer_name: "Bad Mask Root", issuer_key: root_key)
        expect_verification_failed(
          Certificates::FailureReason::NoTrustedPath,
          "no path from CN=localhost to a trust anchor passed every check: the anchor CN=Bad Mask Root: an iPAddress constraint whose mask is not contiguous",
        ) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, identity: Certificates::ServiceIdentity.new("localhost"))
        end
      end
    end

    context "just past the boundary: a refused name of 30,000 bytes, of every kind" do
      text = "a" * 30_000
      organization = DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier("2.5.4.10"), DerWriter.element(0x0c_u8, "b".to_slice)))
      common_name = DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier("2.5.4.3"), DerWriter.element(0x0c_u8, text.to_slice)))
      directory_name = DerWriter.sequence(organization, common_name)
      other_type = DerWriter.object_identifier("1.2.3")
      unsupported = "the certificate has a %s name, a kind of name constraint Beryl does not process"
      malformed = "the %s %s is malformed and cannot be checked against the name constraints"
      quoted = %("#{"a" * 512}"... (cut, 30000 bytes))
      # The kind, its tag, the constraint, the name, and the reason given.
      list_of_cases = [
        {"OtherName", 0xa0_u8, DerWriter.concat([other_type, DerWriter.context(0, DerWriter.element(0x0c_u8, "b".to_slice))]),
         DerWriter.concat([other_type, DerWriter.context(0, DerWriter.element(0x0c_u8, text.to_slice))]), unsupported % "OtherName"},
        {"ElectronicMailAddress", 0x81_u8, "b.test".to_slice, text.to_slice, malformed % {"ElectronicMailAddress", quoted}},
        {"DomainName", 0x82_u8, "b.test".to_slice, text.to_slice, malformed % {"DomainName", quoted}},
        {"X400Address", 0xa3_u8, DerWriter.octet_string(Bytes[1]), DerWriter.octet_string(text.to_slice), unsupported % "X400Address"},
        {"DirectoryName", 0xa4_u8, DerWriter.element(0x30_u8, organization), directory_name,
         "the DirectoryName 2.5.4.10=b, CN=#{"a" * 497}... (cut, #{directory_name.size} bytes) is excluded by the name constraints"},
        {"ElectronicDataInterchange", 0xa5_u8, DerWriter.context(1, DerWriter.element(0x0c_u8, "b".to_slice)),
         DerWriter.context(1, DerWriter.element(0x0c_u8, text.to_slice)), unsupported % "ElectronicDataInterchange"},
        {"UniformResourceIdentifier", 0x86_u8, "b.test".to_slice, text.to_slice, malformed % {"UniformResourceIdentifier", quoted}},
        {"InternetProtocolAddress", 0x87_u8, Bytes[10, 0, 0, 0, 255, 0, 0, 0], Bytes.new(30_000, 0x0a_u8),
         malformed % {"InternetProtocolAddress", "#{"0a" * 256}... (cut, 30000 bytes)"}},
        {"RegisteredIdentifier", 0x88_u8, Bytes[0x2a, 3], Bytes.new(30_000, 0x01_u8), unsupported % "RegisteredIdentifier"},
      ]

      it "has a case for each kind" do
        list_of_cases.map(&.[0]).should eq(Certificates::GeneralName::Kind.names)
      end

      list_of_cases.each do |kind, tag, constraint, name, reason|
        it "prints at most 512 bytes of a name of the kind #{kind}" do
          root_key = V1::P256::PrivateKey.generate
          subtree = DerWriter.sequence(DerWriter.element(tag, constraint))
          root = build_ca_certificate(common_name: "Kinds", issuer_name: "Kinds", subject_key: root_key, issuer_key: root_key, is_self_signed: true,
            name_constraints_value: DerWriter.sequence(DerWriter.context(1, subtree)))
          san = TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(tag, name)))
          leaf = build_leaf_certificate(issuer_name: "Kinds", issuer_key: root_key, san_extension: san)
          expect_verification_failed(Certificates::FailureReason::NoTrustedPath,
            "no path from CN=localhost to a trust anchor passed every check: CN=localhost: #{reason} of CN=Kinds") do
            Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf)
          end
        end
      end
    end

    context "at the boundary: name constraint comparison budget (RFC 5280 §6.1.4(g), CERT-25)" do
      it "defaults to 250,000 comparisons and verifies a chain at exact budget N (4 comparisons)" do
        Certificates::ChainVerification::Limits.new.largest_name_constraint_comparison_count.should eq(250_000)

        root_key = V1::P256::PrivateKey.generate
        int_key = V1::P256::PrivateKey.generate
        root = build_ca_certificate(common_name: "NC Budget Root", issuer_name: "NC Budget Root",
          subject_key: root_key, issuer_key: root_key, is_self_signed: true)
        permitted = DerWriter.element(0xa0_u8,
          DerWriter.sequence(DerWriter.element(0x82_u8, "example.org".to_slice)) +
          DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice)))
        intermediate = build_ca_certificate(common_name: "NC Budget Int", issuer_name: "NC Budget Root",
          subject_key: int_key, issuer_key: root_key, name_constraints_value: DerWriter.sequence(permitted))

        san_entries = ["a.example.com", "b.example.com"].map { |name| DerWriter.element(0x82_u8, name.to_slice) }
        san_body = DerWriter.element(0x30_u8, IO::Memory.new.tap { |io| san_entries.each { |entry| io.write(entry) } }.to_slice)
        leaf = build_leaf_certificate(issuer_name: "NC Budget Int", issuer_key: int_key,
          san_extension: TestCertificateAuthority.extension("2.5.29.17", false, san_body))

        store = Certificates::TrustStore.new([root])
        identity = Certificates::ServiceIdentity.new("a.example.com")

        # Default limit with 1 comparison (single name against single subtree) also passes.
        single_permitted = DerWriter.element(0xa0_u8, DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice)))
        single_int = build_ca_certificate(common_name: "NC Single Int", issuer_name: "NC Budget Root",
          subject_key: int_key, issuer_key: root_key, name_constraints_value: DerWriter.sequence(single_permitted))
        single_leaf = build_leaf_certificate(issuer_name: "NC Single Int", issuer_key: int_key,
          san_extension: TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "a.example.com".to_slice))))
        Certificates::ChainVerification.new(store).verify(single_leaf, [single_int], identity: identity).size.should eq(3)

        # Exact custom budget N = 4 (2 leaf names x 2 subtrees) passes.
        exact_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 4)
        Certificates::ChainVerification.new(store, limits: exact_limits)
          .verify(leaf, [intermediate], identity: identity).size.should eq(3)
      end
    end

    context "just past the boundary: name constraint comparison budget (RFC 5280 §6.1.4(g), CERT-25)" do
      it "raises VerificationFailed with BudgetExceeded when 1 more comparison is needed (N = 3 for 4 comparisons)" do
        root_key = V1::P256::PrivateKey.generate
        int_key = V1::P256::PrivateKey.generate
        root = build_ca_certificate(common_name: "NC Budget Root", issuer_name: "NC Budget Root",
          subject_key: root_key, issuer_key: root_key, is_self_signed: true)
        permitted = DerWriter.element(0xa0_u8,
          DerWriter.sequence(DerWriter.element(0x82_u8, "example.org".to_slice)) +
          DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice)))
        intermediate = build_ca_certificate(common_name: "NC Budget Int", issuer_name: "NC Budget Root",
          subject_key: int_key, issuer_key: root_key, name_constraints_value: DerWriter.sequence(permitted))

        san_entries = ["a.example.com", "b.example.com"].map { |name| DerWriter.element(0x82_u8, name.to_slice) }
        san_body = DerWriter.element(0x30_u8, IO::Memory.new.tap { |io| san_entries.each { |entry| io.write(entry) } }.to_slice)
        leaf = build_leaf_certificate(issuer_name: "NC Budget Int", issuer_key: int_key,
          san_extension: TestCertificateAuthority.extension("2.5.29.17", false, san_body))

        tight_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 3)
        error = expect_raises(Certificates::VerificationFailed) do
          Certificates::ChainVerification.new(Certificates::TrustStore.new([root]), limits: tight_limits)
            .verify(leaf, [intermediate], identity: Certificates::ServiceIdentity.new("a.example.com"))
        end
        error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
        error.message.should eq("path building stopped at its budget: name constraint comparisons")
      end
    end
  end
end

# A server leaf with one common name for each of *list_of_common_names*.
private def build_leaf_with_names(list_of_common_names : Array(String), list_of_dns_names : Array(String),
                                  key : V1::P256::PrivateKey = V1::P256::PrivateKey.generate) : Certificates::Certificate
  list_of_attributes = list_of_common_names.map do |name|
    DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier("2.5.4.3"), DerWriter.element(0x0c_u8, name.to_slice)))
  end
  TestCertificateAuthority.build(
    issuer_name: "Issuer", subject_name: "", subject: DerWriter.element(0x30_u8, DerWriter.concat(list_of_attributes)),
    subject_public_key_info: TestCertificateAuthority.p256_public_key_info(key.public_key),
    extensions: [
      TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.element(0x30_u8, DerWriter.concat(list_of_dns_names.map { |name| DerWriter.element(0x82_u8, name.to_slice) }))),
    ], not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: key)
end

describe Beryl::Certificates::ChainVerification do
  describe ".leaf_profile_violation" do
    purpose = Certificates::Purpose::ServerAuthentication
    usage = Certificates::KeyUsage::None

    it "accepts common names that copy a dNSName entry or equal none" do
      leaf = build_leaf_with_names(["a.test", "B.test", "other"], ["a.test", "B.test", "c.test"])
      Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage).should be_nil
    end

    it "prints a hostile common name on one line, in every message" do
      {
        {"é\n\u{202E}", "a.test", %(the common name "é\\0A\\E2\\80\\AE" is not ASCII)},
        {"xn--a\n", "a.test", %(the common name "xn--a\\0A" holds an A-label that is not a copy of a dNSName entry)},
        {"A\nB", "a\nb", %(the common name "A\\0AB" differs from its dNSName entry in letter case)},
        {"xn--#{"a" * 600}", "a.test", %(the common name "xn--#{"a" * 508}"... (cut, 604 bytes) holds an A-label that is not a copy of a dNSName entry)},
        {"001.2.3.4", "a.test", %(the common name "001.2.3.4" is an IP address not in canonical form)},
      }.each do |common_name, dns_name, message|
        leaf = build_leaf_with_names([common_name], [dns_name])
        Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage).should eq(message)
      end
    end

    it "refuses a common name that differs from an entry in letter case, on either side" do
      { {"A.test", "a.test"}, {"a.test", "A.test"} }.each do |common_name, dns_name|
        leaf = build_leaf_with_names(["other", common_name], ["b.test", dns_name])
        Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage)
          .should eq(%(the common name "#{common_name}" differs from its dNSName entry in letter case))
      end
    end

    context "at the boundary: as many names as 64 KiB hold" do
      it "charges each name once, so twice the names cost twice the units" do
        list_of_costs = {500, 1_000, 2_000}.map do |count|
          leaf = build_leaf_with_names(Array.new(count) { "zzzy" }, Array.new(count * 5 // 2) { "zzzz" })
          leaf.encoded.size.should be < 65_536
          budget = Certificates::WorkBudget.new(UInt64::MAX)
          Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage, budget).should be_nil
          budget.spent_unit_count
        end
        # 400 units and 10 for each of 4 bytes, for 3.5 names per count.
        list_of_costs.should eq({770_000_u64, 1_540_000_u64, 3_080_000_u64})
      end
    end

    context "just past the boundary: one name more than the budget holds" do
      it "raises Spent before that name is looked up" do
        leaf = build_leaf_with_names(["zzzy"] * 2, ["zzzz"] * 3)
        Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage, Certificates::WorkBudget.new(2_200_u64)).should be_nil
        expect_raises(Certificates::WorkBudget::Spent, "1760 of 2199 work units used, and the next step needs 440") do
          Certificates::ChainVerification.leaf_profile_violation(leaf, purpose, usage, Certificates::WorkBudget.new(2_199_u64))
        end
      end
    end
  end
end

describe "A TLS connection to a server whose certificate holds thousands of names" do
  it "ends with the ordinary refusal of an unknown issuer, within the default budget" do
    key = V1::P256::PrivateKey.generate
    leaf = build_leaf_with_names(Array.new(2_000) { "zzzy" }, ["localhost"] + Array.new(5_000) { "zzzz" }, key)
    server_context = TLS::Context::Server.new
    server_context.certified_key = TLS::CertifiedKey.new([leaf], key)
    TlsHarness.connect(server_context, TlsHarness.client_context) do |client_result, _|
      rejection = client_result.as(TLS::CertificateRejected)
      rejection.alert_description.should eq(TLS::AlertDescription::UnknownCa)
      rejection.message.to_s.bytesize.should be < 700
    end
  end
end
