require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1

private def build_nc_budget_ca(
  *,
  common_name : String,
  issuer_name : String,
  subject_key : V1::P256::PrivateKey,
  issuer_key : V1::P256::PrivateKey,
  extra_extensions : Array(Bytes) = [] of Bytes,
  is_root : Bool = false,
) : Certificates::Certificate
  spki = TestCertificateAuthority.p256_public_key_info(subject_key.public_key)
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki))),
  ]
  unless is_root
    aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
    extensions << TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki)))
  end
  extensions.concat(extra_extensions)
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: common_name,
    subject_public_key_info: spki, extensions: extensions,
    not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: issuer_key,
  )
end

private def build_nc_budget_leaf(issuer_name : String, issuer_key : V1::P256::PrivateKey, dns_names : Array(String)) : Certificates::Certificate
  leaf_key = V1::P256::PrivateKey.generate
  spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
  san_entries = dns_names.map { |name| DerWriter.element(0x82_u8, name.to_slice) }
  san_body = DerWriter.element(0x30_u8, IO::Memory.new.tap { |io| san_entries.each { |entry| io.write(entry) } }.to_slice)
  aki = TestCertificateAuthority.key_identifier(TestCertificateAuthority.p256_public_key_info(issuer_key.public_key))
  extensions = [
    TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
    TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
    TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
    TestCertificateAuthority.extension("2.5.29.17", false, san_body),
    TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(spki))),
    TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, aki))),
  ]
  TestCertificateAuthority.build(
    issuer_name: issuer_name, subject_name: dns_names.first,
    subject_public_key_info: spki, extensions: extensions,
    not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: issuer_key,
  )
end

describe "Beryl::Certificates::ChainVerification name constraint comparison budget (CERT-25)" do
  it "enforces the name constraint comparison budget (default 250,000, exact N accepted, N - 1 BudgetExceeded) (CERT-25)" do
    Certificates::ChainVerification::Limits.new.largest_name_constraint_comparison_count.should eq(250_000)

    root_key = V1::P256::PrivateKey.generate
    int_key = V1::P256::PrivateKey.generate
    root = build_nc_budget_ca(
      common_name: "NC Budget Root", issuer_name: "NC Budget Root",
      subject_key: root_key, issuer_key: root_key, is_root: true,
    )

    permitted_subtrees = DerWriter.element(0xa0_u8,
      DerWriter.sequence(DerWriter.element(0x82_u8, "example.org".to_slice)) +
      DerWriter.sequence(DerWriter.element(0x82_u8, "example.com".to_slice)))
    nc_ext = TestCertificateAuthority.extension("2.5.29.30", true, DerWriter.sequence(permitted_subtrees))
    intermediate = build_nc_budget_ca(
      common_name: "NC Budget Int", issuer_name: "NC Budget Root",
      subject_key: int_key, issuer_key: root_key, extra_extensions: [nc_ext],
    )
    leaf = build_nc_budget_leaf("NC Budget Int", int_key, ["a.example.com", "b.example.com"])
    store = Certificates::TrustStore.new([root])
    identity = Certificates::ServiceIdentity.new("a.example.com")

    Certificates::ChainVerification.new(store).verify(leaf, [intermediate], identity: identity).size.should eq(3)

    exact_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 4)
    Certificates::ChainVerification.new(store, limits: exact_limits)
      .verify(leaf, [intermediate], identity: identity).size.should eq(3)

    tight_limits = Certificates::ChainVerification::Limits.new(largest_name_constraint_comparison_count: 3)
    error = expect_raises(Certificates::VerificationFailed, /\Apath building stopped at its budget: name constraint comparisons\z/) do
      Certificates::ChainVerification.new(store, limits: tight_limits).verify(leaf, [intermediate], identity: identity)
    end
    error.reason.should eq(Certificates::FailureReason::BudgetExceeded)
  end
end
