require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1

private def expect_verification_failed(reason : Certificates::FailureReason, message : Regex, &) : Nil
  error = expect_raises(Certificates::VerificationFailed, message) { yield }
  error.reason.should eq(reason)
end

private def build_ca_cert(
  *,
  common_name : String,
  issuer_name : String,
  subject_key : V1::P256::PrivateKey,
  issuer_key : V1::P256::PrivateKey,
  extensions : Array(Bytes),
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
) : Certificates::Certificate
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: common_name,
    subject_public_key_info: spki, extensions: extensions,
    not_before: not_before, not_after: not_after, signer: issuer_key,
  )
end

private def standard_ca_extensions(subject_key : V1::P256::PrivateKey, issuer_key : V1::P256::PrivateKey?) : Array(Bytes)
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
    TestCertificateAuthority.extension("2.5.29.14", false,
      DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki))),
  ]
  if issuer_key
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  extensions
end

private def build_leaf_cert(
  *,
  issuer_name : String,
  issuer_key : V1::P256::PrivateKey,
  dns_names : Array(String),
  not_before : Time = Time.utc - 1.day,
  not_after : Time = Time.utc + 30.days,
) : Certificates::Certificate
  leaf_key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  san_entries = dns_names.map { |name| DerWriter.element(0x82_u8, name.to_slice) }
  san_body = DerWriter.element(0x30_u8, IO::Memory.new.tap { |io| san_entries.each { |entry| io.write(entry) } }.to_slice)
  aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
    TestCertificateAuthority.extension("2.5.29.37", false,
      DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
    TestCertificateAuthority.extension("2.5.29.17", false, san_body),
    TestCertificateAuthority.extension("2.5.29.14", false,
      DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki))),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki))),
  ]
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: dns_names.first,
    subject_public_key_info: spki, extensions: extensions,
    not_before: not_before, not_after: not_after, signer: issuer_key,
  )
end

private def build_raw_certificate(inner_algorithm : Bytes, outer_algorithm : Bytes) : Bytes
  key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(key.public_key)
  now = Time.unix(Time.utc.to_unix)
  tbs = DerWriter.sequence(
    DerWriter.context(0, DerWriter.small_integer(2)),
    DerWriter.small_integer(1),
    inner_algorithm,
    TestCertificateAuthority.name("Alg Match CA"),
    DerWriter.sequence(TestCertificateAuthority.time(now - 1.hour), TestCertificateAuthority.time(now + 1.day)),
    TestCertificateAuthority.name("alg.example.com"),
    spki,
  )
  signature = key.sign(tbs)
  DerWriter.sequence(tbs, outer_algorithm, DerWriter.element(0x03_u8, Bytes[0_u8] + signature))
end

private def build_signed_crl(
  issuer_name : String,
  issuer_key : V1::P256::PrivateKey,
  this_update : Time,
  next_update : Time,
) : Certificates::CertificateRevocationList
  algorithm = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
  crl_number_ext = TestCertificateAuthority.extension("2.5.29.20", false, DerWriter.small_integer(1))
  tbs = DerWriter.sequence(
    DerWriter.small_integer(1),
    algorithm,
    TestCertificateAuthority.name(issuer_name),
    TestCertificateAuthority.time(this_update),
    TestCertificateAuthority.time(next_update),
    DerWriter.context(0, DerWriter.sequence(crl_number_ext)),
  )
  signature = issuer_key.sign(tbs)
  der = DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0_u8] + signature))
  Certificates::CertificateRevocationList.new(der)
end

describe "RFC 5280 remaining boundary limits (CERT-25, CERT-33, CERT-42, CERT-44; closes #190)" do
  it "enforces the name constraint comparison budget (default 250,000, exact N accepted, N - 1 BudgetExceeded) (CERT-25)" do
    Certificates::ChainVerification::Limits.new.largest_name_constraint_comparison_count.should eq(250_000)

    root_key = V1::P256::PrivateKey.generate
    int_key = V1::P256::PrivateKey.generate
    root = build_ca_cert(
      common_name: "NC Budget Root", issuer_name: "NC Budget Root",
      subject_key: root_key, issuer_key: root_key,
      extensions: standard_ca_extensions(root_key, nil),
    )

    # Permitted subtrees: [example.org, example.com]. A leaf with two DNS SANs
    # matching example.com checks each SAN against example.org (miss) then
    # example.com (hit): 2 x 2 = 4 comparisons total.
    permitted_subtrees = DerWriter.element(0xa0_u8,
      DerWriter.sequence(DerWriter.element(0x82_u8, "example.org".to_slice)) +
      DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice)))
    nc_ext = TestCertificateAuthority.extension("2.5.29.30", true, DerWriter.sequence(permitted_subtrees))
    intermediate = build_ca_cert(
      common_name: "NC Budget Int", issuer_name: "NC Budget Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: standard_ca_extensions(int_key, root_key) + [nc_ext],
    )
    leaf = build_leaf_cert(
      issuer_name: "NC Budget Int", issuer_key: int_key,
      dns_names: ["a.example.com", "b.example.com"],
    )
    store = Certificates::TrustStore.new([root])
    identity = Certificates::ServiceIdentity.new("a.example.com")

    # Default limit (250,000) passes cleanly.
    Certificates::ChainVerification.new(store).verify(leaf, [intermediate], identity: identity).size.should eq(3)

    # Exact custom budget (4 comparisons) succeeds.
    exact_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 4)
    Certificates::ChainVerification.new(store, limits: exact_limits)
      .verify(leaf, [intermediate], identity: identity).size.should eq(3)

    # One step below (3 comparisons) raises BudgetExceeded with exact message.
    tight_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 3)
    expect_verification_failed(
      Certificates::FailureReason::BudgetExceeded,
      /\Apath building stopped at its budget: name constraint comparisons\z/
    ) do
      Certificates::ChainVerification.new(store, limits: tight_limits).verify(leaf, [intermediate], identity: identity)
    end
  end

  it "enforces CRL thisUpdate and nextUpdate inclusive whole-second edges (CERT-33)" do
    now = Time.unix(Time.utc.to_unix)
    this_update = now
    next_update = now + 10.minutes

    root_key = V1::P256::PrivateKey.generate
    root = build_ca_cert(
      common_name: "CRL Window Root", issuer_name: "CRL Window Root",
      subject_key: root_key, issuer_key: root_key,
      extensions: standard_ca_extensions(root_key, nil),
      not_before: now - 1.hour, not_after: now + 1.day,
    )
    leaf = build_leaf_cert(
      issuer_name: "CRL Window Root", issuer_key: root_key,
      dns_names: ["crl.example.com"],
      not_before: now - 1.hour, not_after: now + 1.day,
    )
    crl = build_signed_crl("CRL Window Root", root_key, this_update, next_update)

    # Exact edges on unusable_reason: inclusive at both ends, refused 1 second outside.
    crl.unusable_reason(root, this_update).should be_nil
    crl.unusable_reason(root, this_update - 1.second).should eq(
      "the CRL is not yet in effect (thisUpdate is after the validation time)"
    )
    crl.unusable_reason(root, next_update).should be_nil
    crl.unusable_reason(root, next_update + 1.second).should eq(
      "the CRL is out of date (nextUpdate is before the validation time)"
    )

    # Through ChainVerification#verify: exact edges pass, 1 second outside raises Revoked.
    verifier = Certificates::ChainVerification.new(Certificates::TrustStore.new([root]))
    identity = Certificates::ServiceIdentity.new("crl.example.com")

    verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: this_update,
      list_of_revocation_lists: [crl]).size.should eq(2)
    verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: next_update,
      list_of_revocation_lists: [crl]).size.should eq(2)

    expect_verification_failed(Certificates::FailureReason::Revoked, /thisUpdate is after the validation time/) do
      verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: this_update - 1.second,
        list_of_revocation_lists: [crl])
    end

    expect_verification_failed(Certificates::FailureReason::Revoked, /nextUpdate is before the validation time/) do
      verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: next_update + 1.second,
        list_of_revocation_lists: [crl])
    end
  end

  it "requires identical inner and outer signature AlgorithmIdentifier bytes (CERT-42)" do
    ecdsa_sha256 = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.2"))
    ecdsa_sha384 = DerWriter.sequence(DerWriter.object_identifier("1.2.840.10045.4.3.3"))
    rsa_sha256_null = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"), DerWriter.element(0x05_u8, Bytes.empty))
    rsa_sha256_bare = DerWriter.sequence(DerWriter.object_identifier("1.2.840.113549.1.1.11"))

    # Valid: identical identifiers both places.
    Certificates::Certificate.new(build_raw_certificate(ecdsa_sha256, ecdsa_sha256)).signature_algorithm.encoded.should eq(ecdsa_sha256)
    Certificates::Certificate.new(build_raw_certificate(rsa_sha256_null, rsa_sha256_null)).signature_algorithm.encoded.should eq(rsa_sha256_null)

    expected_error = "the signature algorithm differs inside and outside the signed part (RFC 5280 §4.1.1.2)"

    # Refused: different OIDs (ecdsa-with-SHA256 inside, ecdsa-with-SHA384 outside).
    expect_raises(Certificates::MalformedCertificate, expected_error) do
      Certificates::Certificate.new(build_raw_certificate(ecdsa_sha256, ecdsa_sha384))
    end

    # Refused: same OID, NULL parameters inside and absent outside (encoding mismatch).
    expect_raises(Certificates::MalformedCertificate, expected_error) do
      Certificates::Certificate.new(build_raw_certificate(rsa_sha256_null, rsa_sha256_bare))
    end
  end

  it "enforces issuer profile reasons: critical basicConstraints, cA TRUE, and keyCertSign (CERT-44)" do
    root_key = V1::P256::PrivateKey.generate
    int_key = V1::P256::PrivateKey.generate
    root = build_ca_cert(
      common_name: "Issuer Profile Root", issuer_name: "Issuer Profile Root",
      subject_key: root_key, issuer_key: root_key,
      extensions: standard_ca_extensions(root_key, nil),
    )
    spki = TestCertificateAuthority.p256_public_key_info(int_key.public_key)
    ski_ext = TestCertificateAuthority.extension("2.5.29.14", false,
      DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki)))
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(root_key.public_key))
    aki_ext = TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))

    bc_ca_true = DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))
    bc_ca_false = DerWriter.element(0x30_u8, Bytes.empty)
    ku_key_cert_sign = DerWriter.element(0x03_u8, Bytes[1, 0x06])
    ku_digital_sig_only = DerWriter.element(0x03_u8, Bytes[7, 0x80])

    store = Certificates::TrustStore.new([root])
    verifier = Certificates::ChainVerification.new(store)
    identity = Certificates::ServiceIdentity.new("issuer.example.com")

    # Valid intermediate: critical basicConstraints (cA TRUE) + keyUsage with keyCertSign.
    valid_int = build_ca_cert(
      common_name: "Valid Int", issuer_name: "Issuer Profile Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, bc_ca_true),
        TestCertificateAuthority.extension("2.5.29.15", true, ku_key_cert_sign),
        ski_ext, aki_ext,
      ],
    )
    leaf = build_leaf_cert(issuer_name: "Valid Int", issuer_key: int_key, dns_names: ["issuer.example.com"])
    Certificates::ChainVerification.issuer_profile_violation(valid_int).should be_nil
    verifier.verify(leaf, [valid_int], identity: identity).size.should eq(3)

    # Non-critical basicConstraints -> refused with exact reason.
    non_critical_bc_int = build_ca_cert(
      common_name: "Valid Int", issuer_name: "Issuer Profile Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", false, bc_ca_true),
        TestCertificateAuthority.extension("2.5.29.15", true, ku_key_cert_sign),
        ski_ext, aki_ext,
      ],
    )
    Certificates::ChainVerification.issuer_profile_violation(non_critical_bc_int).should eq("basic constraints not marked critical")
    expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /basic constraints not marked critical/) do
      verifier.verify(leaf, [non_critical_bc_int], identity: identity)
    end

    # cA FALSE -> refused with exact reason.
    ca_false_int = build_ca_cert(
      common_name: "Valid Int", issuer_name: "Issuer Profile Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, bc_ca_false),
        TestCertificateAuthority.extension("2.5.29.15", true, ku_key_cert_sign),
        ski_ext, aki_ext,
      ],
    )
    Certificates::ChainVerification.issuer_profile_violation(ca_false_int).should eq("basic constraints without cA")
    expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /basic constraints without cA/) do
      verifier.verify(leaf, [ca_false_int], identity: identity)
    end

    # No basicConstraints -> refused with exact reason.
    no_bc_int = build_ca_cert(
      common_name: "Valid Int", issuer_name: "Issuer Profile Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.15", true, ku_key_cert_sign),
        ski_ext, aki_ext,
      ],
    )
    Certificates::ChainVerification.issuer_profile_violation(no_bc_int).should eq("no basic constraints; an issuer needs cA set")
    expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /no basic constraints; an issuer needs cA set/) do
      verifier.verify(leaf, [no_bc_int], identity: identity)
    end

    # keyUsage present without keyCertSign -> refused with exact reason.
    no_key_cert_sign_int = build_ca_cert(
      common_name: "Valid Int", issuer_name: "Issuer Profile Root",
      subject_key: int_key, issuer_key: root_key,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, bc_ca_true),
        TestCertificateAuthority.extension("2.5.29.15", true, ku_digital_sig_only),
        ski_ext, aki_ext,
      ],
    )
    Certificates::ChainVerification.issuer_profile_violation(no_key_cert_sign_int).should eq("a key usage without keyCertSign")
    expect_verification_failed(Certificates::FailureReason::NoTrustedPath, /a key usage without keyCertSign/) do
      verifier.verify(leaf, [no_key_cert_sign_int], identity: identity)
    end
  end
end
