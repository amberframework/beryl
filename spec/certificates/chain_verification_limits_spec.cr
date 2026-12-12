require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1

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
