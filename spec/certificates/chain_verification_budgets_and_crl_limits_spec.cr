require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias DER = Beryl::Encoding::DER
private alias V1 = Beryl::Crypto::V1

private def expect_verification_failed(reason : Certificates::FailureReason, message : Regex, &) : Nil
  error = expect_raises(Certificates::VerificationFailed, message) { yield }
  error.reason.should eq(reason)
end

# Builds a CA certificate (root or intermediate) signed by *issuer_key*.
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

# Builds a leaf certificate signed by *issuer_key* for *issuer_name*.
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

# Builds a chain of a root, *intermediate_count* intermediates, and a leaf.
# Returns `{root, intermediates, leaf}`.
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

describe "Beryl::Certificates ChainVerification budgets and CRL size limits" do
  describe "path depth limit (RFC 5280 §6.1, CERT-26)" do
    it "verifies 0 and 8 intermediates under the default limit, refuses 9, and enforces a custom limit of 2 vs 3" do
      identity = Certificates::ServiceIdentity.new("localhost")
      Certificates::ChainVerification::Limits.new.largest_path_depth.should eq(8)

      # 0 intermediates (leaf issued directly by root).
      root0, ints0, leaf0 = build_chain_of_depth(0)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root0]))
        .verify(leaf0, ints0, identity: identity).size.should eq(2)

      # Largest valid under default: 8 intermediates.
      root8, ints8, leaf8 = build_chain_of_depth(8)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root8]))
        .verify(leaf8, ints8, identity: identity).size.should eq(10)

      # One step above default: 9 intermediates -> NoTrustedPath.
      root9, ints9, leaf9 = build_chain_of_depth(9)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /\Ano path from CN=localhost to a trust anchor passed every check/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root9])).verify(leaf9, ints9, identity: identity)
      end

      # Custom fast variant: limit 2 accepts 2 and refuses 3.
      limits2 = Certificates::ChainVerification::Limits.new(largest_path_depth: 2)
      root2, ints2, leaf2 = build_chain_of_depth(2)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root2]), limits: limits2)
        .verify(leaf2, ints2, identity: identity).size.should eq(4)

      root3, ints3, leaf3 = build_chain_of_depth(3)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /\Ano path from CN=localhost to a trust anchor passed every check/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root3]), limits: limits2).verify(leaf3, ints3, identity: identity)
      end
    end
  end

  describe "signature check budget (RFC 5280 §6.1, CERT-27)" do
    it "verifies when exact N signature checks suffice and raises BudgetExceeded on N + 1" do
      Certificates::ChainVerification::Limits.new.largest_signature_check_count.should eq(100)
      identity = Certificates::ServiceIdentity.new("localhost")

      # Two decoys with the same subject name as the real intermediate, no AKI on leaf:
      # PathSearch checks leaf against decoy1 (fail #1), decoy2 (fail #2), real_int (pass #3),
      # and real_int against root (pass #4) => exactly 4 signature checks needed.
      root_key = V1::P256::PrivateKey.generate
      root = build_budget_ca(common_name: "Sig Budget Root", issuer_name: "Sig Budget Root",
        subject_key: root_key, issuer_key: root_key, include_aki: false)

      decoy1 = build_budget_ca(common_name: "Shared Int", issuer_name: "Sig Budget Root",
        subject_key: V1::P256::PrivateKey.generate, issuer_key: root_key)
      decoy2 = build_budget_ca(common_name: "Shared Int", issuer_name: "Sig Budget Root",
        subject_key: V1::P256::PrivateKey.generate, issuer_key: root_key)
      real_key = V1::P256::PrivateKey.generate
      real_int = build_budget_ca(common_name: "Shared Int", issuer_name: "Sig Budget Root",
        subject_key: real_key, issuer_key: root_key)
      leaf = build_budget_leaf(issuer_name: "Shared Int", issuer_key: real_key, include_aki: false)

      trust_store = Certificates::TrustStore.new([root])
      intermediates = [decoy1, decoy2, real_int]

      # Exact N = 4 succeeds.
      limits_exact = Certificates::ChainVerification::Limits.new(largest_signature_check_count: 4)
      Certificates::ChainVerification.new(trust_store, limits: limits_exact)
        .verify(leaf, intermediates, identity: identity).size.should eq(3)

      # One step below (limit 3 when 4 are needed) -> BudgetExceeded.
      limits_short = Certificates::ChainVerification::Limits.new(largest_signature_check_count: 3)
      expect_verification_failed(Certificates::FailureReason::BudgetExceeded, /\Apath building stopped at its budget: 3 signatures checked\z/) do
        Certificates::ChainVerification.new(trust_store, limits: limits_short)
          .verify(leaf, intermediates, identity: identity)
      end
    end
  end

  describe "elapsed-time budget with injectable clock (RFC 5280 §6.1, CERT-28)" do
    it "continues at exact 50 ms, raises BudgetExceeded at 50 ms + 1 ns, and refuses immediately under a zero budget" do
      Certificates::ChainVerification::Limits.new.largest_elapsed_time.should eq(50.milliseconds)
      authority = TestCertificateAuthority::Authority.new("Clock Budget Root")
      leaf = authority.issue.list_of_certificates.first
      identity = Certificates::ServiceIdentity.new("localhost")
      base = Time.instant

      # Exact 50 ms elapsed (not > 50 ms) continues and verifies.
      calls = 0
      at_limit_clock = -> : Time::Instant do
        calls += 1
        calls == 1 ? base : base + 50.milliseconds
      end
      Certificates::ChainVerification.new(authority.trust_store, instant_source: at_limit_clock)
        .verify(leaf, identity: identity).size.should eq(2)

      # 50 ms + 1 ns elapsed -> BudgetExceeded "50.0 ms elapsed".
      over_calls = 0
      over_limit_clock = -> : Time::Instant do
        over_calls += 1
        over_calls == 1 ? base : base + 50.milliseconds + 1.nanosecond
      end
      expect_verification_failed(Certificates::FailureReason::BudgetExceeded, /\Apath building stopped at its budget: 50\.0 ms elapsed\z/) do
        Certificates::ChainVerification.new(authority.trust_store, instant_source: over_limit_clock)
          .verify(leaf, identity: identity)
      end

      # Zero budget refuses on the first check once any positive time has elapsed.
      zero_calls = 0
      zero_clock = -> : Time::Instant do
        zero_calls += 1
        zero_calls == 1 ? base : base + 1.nanosecond
      end
      zero_limits = Certificates::ChainVerification::Limits.new(largest_elapsed_time: Time::Span.zero)
      expect_verification_failed(Certificates::FailureReason::BudgetExceeded, /\Apath building stopped at its budget: 0\.0 ms elapsed\z/) do
        Certificates::ChainVerification.new(authority.trust_store, limits: zero_limits, instant_source: zero_clock)
          .verify(leaf, identity: identity)
      end
    end
  end

  describe "presented certificate count and bytesize limits (RFC 5280 §6.1, CERT-29, CERT-30)" do
    it "accepts 1 and 64 presented certificates, refuses 65, and enforces exact bytesize S vs S - 1" do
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

      # One step above count: leaf + 64 intermediates = 65 certificates -> TooManyCertificates.
      sixty_four = Array(Certificates::Certificate).new(64, filler)
      total_65_bytes = leaf.encoded.size + sixty_four.sum(&.encoded.size)
      expect_verification_failed(
        Certificates::FailureReason::TooManyCertificates,
        /\A65 certificates of #{total_65_bytes} bytes were presented; the limits are 64 and 65536\z/,
      ) do
        Certificates::ChainVerification.new(authority.trust_store).verify(leaf, sixty_four, identity: identity)
      end

      # Presented bytesize edge: exact size S accepted, S - 1 refused with TooManyCertificates.
      exact_size = leaf.encoded.size + filler.encoded.size
      exact_limits = Certificates::ChainVerification::Limits.new(largest_presented_bytesize: exact_size)
      Certificates::ChainVerification.new(authority.trust_store, limits: exact_limits)
        .verify(leaf, [filler], identity: identity).size.should eq(2)

      short_limits = Certificates::ChainVerification::Limits.new(largest_presented_bytesize: exact_size - 1)
      expect_verification_failed(
        Certificates::FailureReason::TooManyCertificates,
        /\A2 certificates of #{exact_size} bytes were presented; the limits are 64 and #{exact_size - 1}\z/,
      ) do
        Certificates::ChainVerification.new(authority.trust_store, limits: short_limits)
          .verify(leaf, [filler], identity: identity)
      end
    end
  end

  describe "caller's largest_intermediate_count bound (RFC 5280 §6.1.1, CERT-31)" do
    it "accepts 0 under limit 0 and 1 under limit 1, and refuses 1 under 0 and 2 under 1 with exact message" do
      identity = Certificates::ServiceIdentity.new("localhost")

      root0, ints0, leaf0 = build_chain_of_depth(0)
      Certificates::ChainVerification.new(Certificates::TrustStore.new([root0]))
        .verify(leaf0, ints0, identity: identity, largest_intermediate_count: 0).size.should eq(2)

      root1, ints1, leaf1 = build_chain_of_depth(1)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /the path has 1 intermediates; at most 0 were allowed/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root1]))
          .verify(leaf1, ints1, identity: identity, largest_intermediate_count: 0)
      end

      Certificates::ChainVerification.new(Certificates::TrustStore.new([root1]))
        .verify(leaf1, ints1, identity: identity, largest_intermediate_count: 1).size.should eq(3)

      root2, ints2, leaf2 = build_chain_of_depth(2)
      expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /the path has 2 intermediates; at most 1 were allowed/) do
        Certificates::ChainVerification.new(Certificates::TrustStore.new([root2]))
          .verify(leaf2, ints2, identity: identity, largest_intermediate_count: 1)
      end
    end
  end

  describe "CertificateRevocationList input size limit (RFC 5280 §5, CERT-32)" do
    it "defaults to 16 MiB, accepts a CRL at exact size S, and refuses S - 1 with MalformedCertificate" do
      Certificates::CertificateRevocationList::DEFAULT_LIMITS.largest_input_bytesize.should eq(16 * 1024 * 1024)

      authority = TestCertificateAuthority::Authority.new("CRL Size Root")
      algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
      crl_number_ext = TestCertificateAuthority.extension("2.5.29.20", false, DerWriter.small_integer(1))
      tbs = DerWriter.sequence(
        DerWriter.small_integer(1),
        algorithm,
        TestCertificateAuthority.name(authority.common_name),
        TestCertificateAuthority.time(Time.utc - 1.hour),
        TestCertificateAuthority.time(Time.utc + 1.day),
        DerWriter.context(0, DerWriter.sequence(crl_number_ext)),
      )
      signature = authority.private_key.sign(tbs)
      der = DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
      size = der.size

      # Exact limit S parses cleanly.
      crl = Certificates::CertificateRevocationList.new(der, limits: DER::Limits.new(largest_input_bytesize: size))
      crl.encoded.size.should eq(size)

      # One byte below (S - 1) raises MalformedCertificate with exact message.
      expect_raises(Certificates::MalformedCertificate, /\Athe CRL is malformed: the input has #{size} bytes; the limit is #{size - 1}\z/) do
        Certificates::CertificateRevocationList.new(der, limits: DER::Limits.new(largest_input_bytesize: size - 1))
      end
    end
  end
end
