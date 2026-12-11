require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1

private def build_signed_crl_for_window(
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

describe "Beryl::Certificates::CertificateRevocationList validity window limits (RFC 5280 §5.1.2.4-5, CERT-33)" do
  it "enforces CRL thisUpdate and nextUpdate inclusive whole-second edges (CERT-33)" do
    now = Time.unix(Time.utc.to_unix)
    this_update = now
    next_update = now + 10.minutes

    root_key = V1::P256::PrivateKey.generate
    root_spki = TestCertificateAuthority.p256_public_key_info(root_key.public_key)
    root = TestCertificateAuthority.build(
      issuer_name: "CRL Window Root", subject_name: "CRL Window Root",
      subject_public_key_info: root_spki,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
        TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
        TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(root_spki))),
      ],
      not_before: now - 1.hour, not_after: now + 1.day, signer: root_key,
    )

    leaf_key = V1::P256::PrivateKey.generate
    leaf_spki = TestCertificateAuthority.p256_public_key_info(leaf_key.public_key)
    leaf = TestCertificateAuthority.build(
      issuer_name: "CRL Window Root", subject_name: "crl.example.com",
      subject_public_key_info: leaf_spki,
      extensions: [
        TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.element(0x30_u8, Bytes.empty)),
        TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
        TestCertificateAuthority.extension("2.5.29.37", false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
        TestCertificateAuthority.extension("2.5.29.17", false, DerWriter.sequence(DerWriter.element(0x82_u8, "crl.example.com".to_slice))),
        TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(leaf_spki))),
        TestCertificateAuthority.extension("2.5.29.35", false, DerWriter.sequence(DerWriter.element(0x80_u8, TestCertificateAuthority.key_identifier(root_spki)))),
      ],
      not_before: now - 1.hour, not_after: now + 1.day, signer: root_key,
    )
    crl = build_signed_crl_for_window("CRL Window Root", root_key, this_update, next_update)

    crl.unusable_reason(root, this_update).should be_nil
    crl.unusable_reason(root, this_update - 1.second).should eq(
      "the CRL is not yet in effect (thisUpdate is after the validation time)"
    )
    crl.unusable_reason(root, next_update).should be_nil
    crl.unusable_reason(root, next_update + 1.second).should eq(
      "the CRL is out of date (nextUpdate is before the validation time)"
    )

    verifier = Certificates::ChainVerification.new(Certificates::TrustStore.new([root]))
    identity = Certificates::ServiceIdentity.new("crl.example.com")

    verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: this_update,
      list_of_revocation_lists: [crl]).size.should eq(2)
    verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: next_update,
      list_of_revocation_lists: [crl]).size.should eq(2)

    early_error = expect_raises(Certificates::VerificationFailed, /thisUpdate is after the validation time/) do
      verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: this_update - 1.second,
        list_of_revocation_lists: [crl])
    end
    early_error.reason.should eq(Certificates::FailureReason::Revoked)

    late_error = expect_raises(Certificates::VerificationFailed, /nextUpdate is before the validation time/) do
      verifier.verify(leaf, [] of Certificates::Certificate, identity: identity, time: next_update + 1.second,
        list_of_revocation_lists: [crl])
    end
    late_error.reason.should eq(Certificates::FailureReason::Revoked)
  end
end
