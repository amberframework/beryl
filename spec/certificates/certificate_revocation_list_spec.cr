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
end
