require "../spec_helper"

private def build_minimal_crl_der : Bytes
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
  DerWriter.sequence(tbs, algorithm, DerWriter.element(0x03_u8, Bytes[0] + signature))
end

private def build_signed_crl_for_window(
  issuer_name : String,
  issuer_key : Beryl::Crypto::V1::P256::PrivateKey,
  this_update : Time,
  next_update : Time,
) : Beryl::Certificates::CertificateRevocationList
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
  Beryl::Certificates::CertificateRevocationList.new(der)
end

private def build_crl_window_fixture(this_update : Time, next_update : Time)
  root_key = Beryl::Crypto::V1::P256::PrivateKey.generate
  root_spki = TestCertificateAuthority.p256_public_key_info(root_key.public_key)
  root = TestCertificateAuthority.build(
    issuer_name: "CRL Window Root", subject_name: "CRL Window Root",
    subject_public_key_info: root_spki,
    extensions: [
      TestCertificateAuthority.extension("2.5.29.19", true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
      TestCertificateAuthority.extension("2.5.29.15", true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
      TestCertificateAuthority.extension("2.5.29.14", false, DerWriter.octet_string(TestCertificateAuthority.key_identifier(root_spki))),
    ],
    not_before: this_update - 1.hour, not_after: this_update + 1.day, signer: root_key,
  )

  leaf_key = Beryl::Crypto::V1::P256::PrivateKey.generate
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
    not_before: this_update - 1.hour, not_after: this_update + 1.day, signer: root_key,
  )
  crl = build_signed_crl_for_window("CRL Window Root", root_key, this_update, next_update)
  {root, leaf, crl}
end

describe Beryl::Certificates::CertificateRevocationList do
  describe ".new" do
    it "parses a valid DER-encoded CRL under default limits" do
      der = build_minimal_crl_der
      crl = Beryl::Certificates::CertificateRevocationList.new(der)
      crl.encoded.size.should eq(der.size)
    end

    context "at the boundary: input size limit (RFC 5280 §5, CERT-32)" do
      it "defaults to 16 MiB and accepts a CRL at exact size S" do
        Beryl::Certificates::CertificateRevocationList::DEFAULT_LIMITS.largest_input_bytesize.should eq(16 * 1024 * 1024)

        der = build_minimal_crl_der
        size = der.size
        crl = Beryl::Certificates::CertificateRevocationList.new(der, limits: Beryl::Encoding::DER::Limits.new(largest_input_bytesize: size))
        crl.encoded.size.should eq(size)
      end
    end

    context "just past the boundary: input size limit (RFC 5280 §5, CERT-32)" do
      it "refuses a CRL at size S - 1 with the exact MalformedCertificate message" do
        der = build_minimal_crl_der
        size = der.size
        error = expect_raises(Beryl::Certificates::MalformedCertificate) do
          Beryl::Certificates::CertificateRevocationList.new(der, limits: Beryl::Encoding::DER::Limits.new(largest_input_bytesize: size - 1))
        end
        error.message.should eq("the CRL is malformed: the input has #{size} bytes; the limit is #{size - 1}")
      end
    end
  end

  describe "#unusable_reason" do
    it "accepts a signed CRL whose validation time falls inside its validity window" do
      now = Time.unix(Time.utc.to_unix)
      root, leaf, crl = build_crl_window_fixture(now, now + 10.minutes)
      crl.unusable_reason(root, now + 5.minutes).should be_nil

      verifier = Beryl::Certificates::ChainVerification.new(Beryl::Certificates::TrustStore.new([root]))
      verifier.verify(leaf, [] of Beryl::Certificates::Certificate,
        identity: Beryl::Certificates::ServiceIdentity.new("crl.example.com"),
        time: now + 5.minutes, list_of_revocation_lists: [crl]).size.should eq(2)
    end

    context "at the boundary: inclusive whole-second thisUpdate and nextUpdate edges (RFC 5280 §5.1.2.4, §5.1.2.5, §6.3.3, CERT-33)" do
      it "accepts validation times equal to thisUpdate and nextUpdate" do
        this_update = Time.unix(Time.utc.to_unix)
        next_update = this_update + 10.minutes
        root, leaf, crl = build_crl_window_fixture(this_update, next_update)
        verifier = Beryl::Certificates::ChainVerification.new(Beryl::Certificates::TrustStore.new([root]))
        identity = Beryl::Certificates::ServiceIdentity.new("crl.example.com")

        crl.unusable_reason(root, this_update).should be_nil
        crl.unusable_reason(root, next_update).should be_nil
        verifier.verify(leaf, [] of Beryl::Certificates::Certificate,
          identity: identity, time: this_update, list_of_revocation_lists: [crl]).size.should eq(2)
        verifier.verify(leaf, [] of Beryl::Certificates::Certificate,
          identity: identity, time: next_update, list_of_revocation_lists: [crl]).size.should eq(2)
      end
    end

    context "just past the boundary: 1 second before thisUpdate and 1 second after nextUpdate (RFC 5280 §5.1.2.4, §5.1.2.5, §6.3.3, CERT-33)" do
      it "reports the exact unusable_reason and fails ChainVerification with Revoked" do
        this_update = Time.unix(Time.utc.to_unix)
        next_update = this_update + 10.minutes
        root, leaf, crl = build_crl_window_fixture(this_update, next_update)
        verifier = Beryl::Certificates::ChainVerification.new(Beryl::Certificates::TrustStore.new([root]))
        identity = Beryl::Certificates::ServiceIdentity.new("crl.example.com")

        not_yet_reason = "the CRL is not yet in effect (thisUpdate is after the validation time)"
        crl.unusable_reason(root, this_update - 1.second).should eq(not_yet_reason)
        early_error = expect_raises(Beryl::Certificates::VerificationFailed) do
          verifier.verify(leaf, [] of Beryl::Certificates::Certificate,
            identity: identity, time: this_update - 1.second, list_of_revocation_lists: [crl])
        end
        early_error.reason.should eq(Beryl::Certificates::FailureReason::Revoked)
        early_error.message.should eq("no path from CN=crl.example.com to a trust anchor passed every check: a CRL from CN=CRL Window Root cannot be used: #{not_yet_reason}")

        out_of_date_reason = "the CRL is out of date (nextUpdate is before the validation time)"
        crl.unusable_reason(root, next_update + 1.second).should eq(out_of_date_reason)
        late_error = expect_raises(Beryl::Certificates::VerificationFailed) do
          verifier.verify(leaf, [] of Beryl::Certificates::Certificate,
            identity: identity, time: next_update + 1.second, list_of_revocation_lists: [crl])
        end
        late_error.reason.should eq(Beryl::Certificates::FailureReason::Revoked)
        late_error.message.should eq("no path from CN=crl.example.com to a trust anchor passed every check: a CRL from CN=CRL Window Root cannot be used: #{out_of_date_reason}")
      end
    end
  end
end
