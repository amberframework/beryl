require "../spec_helper"

# A wildcard may not cover a suffix from the ICANN section of the Public
# Suffix List (`*.com`, `*.co.uk`): no CA may issue one (CA/Browser Forum
# baseline requirements §3.2.2.6). A wildcard directly under a suffix from
# the PRIVATE section (`*.s3.amazonaws.com`, `*.appspot.com`) is one the
# suffix's operator holds for its own names; the baseline requirements tell
# CAs to consult the ICANN section only, and Chromium does the same when it
# verifies (`EXCLUDE_PRIVATE_REGISTRIES`). Issue #81.

private def wildcard_matches?(presented : String, reference : String) : Bool
  reference_name = Beryl::Certificates::ServiceIdentity.new(reference).domain_name
  raise ArgumentError.new("#{reference} is not a domain name") unless reference_name
  Beryl::Certificates::ServiceIdentity.domain_name_matches?(presented, reference_name)
end

private def verify_chain_for(wildcard : String, reference : String) : Array(Beryl::Certificates::Certificate)
  authority = TestCertificateAuthority::Authority.new
  certified_key = authority.issue(list_of_dns_names: [wildcard], list_of_ip_addresses: [] of Bytes)
  verification = Beryl::Certificates::ChainVerification.new(authority.trust_store)
  verification.verify(certified_key.list_of_certificates.first, identity: Beryl::Certificates::ServiceIdentity.new(reference))
end

describe "a wildcard and the Public Suffix List" do
  it "verifies the certificate S3 presents for a virtual-hosted bucket name" do
    path = verify_chain_for("*.s3.us-east-2.amazonaws.com", "example-bucket.s3.us-east-2.amazonaws.com")
    path.size.should eq(2)
    path.first.list_of_dns_names.should eq(["*.s3.us-east-2.amazonaws.com"])
  end

  it "refuses a wildcard over a multi-label ICANN suffix with a name mismatch" do
    error = expect_raises(Beryl::Certificates::VerificationFailed, "no subject alternative name of the leaf matches example.co.uk") do
      verify_chain_for("*.co.uk", "example.co.uk")
    end
    error.reason.should eq(Beryl::Certificates::FailureReason::NameMismatch)
  end

  it "accepts a wildcard directly under a PRIVATE-section suffix" do
    wildcard_matches?("*.s3.us-east-2.amazonaws.com", "example-bucket.s3.us-east-2.amazonaws.com").should be_true
    wildcard_matches?("*.s3.amazonaws.com", "example-bucket.s3.amazonaws.com").should be_true
    wildcard_matches?("*.appspot.com", "my-app.appspot.com").should be_true
    wildcard_matches?("*.github.io", "octocat.github.io").should be_true
    # Under a PRIVATE-section wildcard rule (`*.compute.amazonaws.com`).
    wildcard_matches?("*.us-east-1.compute.amazonaws.com", "ec2-192-0-2-1.us-east-1.compute.amazonaws.com").should be_true
  end

  it "accepts a wildcard over a registrable name whose parent is an ICANN suffix" do
    # `amazonaws.com` is registrable under `com`; `s3.amazonaws.com` is the
    # PRIVATE suffix one label below it.
    wildcard_matches?("*.amazonaws.com", "s3.amazonaws.com").should be_true
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("amazonaws.com").should be_false
  end

  it "refuses a wildcard over an ICANN-section suffix" do
    wildcard_matches?("*.com", "example.com").should be_false
    wildcard_matches?("*.co.uk", "example.co.uk").should be_false
    wildcard_matches?("*.org.uk", "example.org.uk").should be_false
    # Under an ICANN-section wildcard rule (`*.ck`), and its exception (`!www.ck`).
    wildcard_matches?("*.example.ck", "www.example.ck").should be_false
    wildcard_matches?("*.www.ck", "host.www.ck").should be_true
  end

  it "keeps the wildcard to the whole left-most label, matching one label" do
    wildcard_matches?("*.s3.amazonaws.com", "a.b.s3.amazonaws.com").should be_false
    wildcard_matches?("*.s3.amazonaws.com", "s3.amazonaws.com").should be_false
    wildcard_matches?("b*.s3.amazonaws.com", "bucket.s3.amazonaws.com").should be_false
    wildcard_matches?("bucket.*.amazonaws.com", "bucket.s3.amazonaws.com").should be_false
  end

  it "matches a public suffix named exactly, with no wildcard" do
    wildcard_matches?("s3.amazonaws.com", "s3.amazonaws.com").should be_true
    wildcard_matches?("co.uk", "co.uk").should be_true
  end

  it "reads only the ICANN section of the list" do
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("com").should be_true
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("co.uk").should be_true
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("example.ck").should be_true
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("www.ck").should be_false
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("s3.amazonaws.com").should be_false
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("appspot.com").should be_false
    Beryl::Certificates::PublicSuffixList.icann_public_suffix?("example.com").should be_false
  end
end
