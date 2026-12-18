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
      it "verifies at 0 elapsed time under both default and zero budgets and at exact 50 ms" do
        Certificates::ChainVerification::Limits.new.largest_elapsed_time.should eq(50.milliseconds)
        authority = TestCertificateAuthority::Authority.new("Clock Budget Root")
        leaf = authority.issue.list_of_certificates.first
        identity = Certificates::ServiceIdentity.new("localhost")
        base = Time.instant
        frozen_clock = -> : Time::Instant { base }
        zero_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: Time::Span.zero)

        # Smallest valid elapsed duration (0 ns) succeeds under both the default 50 ms limit and a zero budget.
        Certificates::ChainVerification.new(authority.trust_store, instant_source: frozen_clock)
          .verify(leaf, identity: identity).size.should eq(2)
        Certificates::ChainVerification.new(authority.trust_store, limits: zero_limits, instant_source: frozen_clock)
          .verify(leaf, identity: identity).size.should eq(2)

        # Exact 50 ms elapsed (not > 50 ms) continues and verifies.
        calls = 0
        at_limit_clock = -> : Time::Instant do
          calls += 1
          calls == 1 ? base : base + 50.milliseconds
        end
        Certificates::ChainVerification.new(authority.trust_store, instant_source: at_limit_clock)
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
          Certificates::ChainVerification.new(authority.trust_store, instant_source: over_limit_clock)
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
