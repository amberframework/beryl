require "../spec_helper"

# A policyConstraints extension (RFC 5280 §4.2.1.11) carries
# requireExplicitPolicy and inhibitPolicyMapping, which only the certificate
# policy processing of RFC 5280 §6.1 acts on. Beryl does not run that
# processing, so a critical policyConstraints extension is one it does not
# process and the certificate is refused (RFC 5280 §4.2), on the leaf, an
# intermediate or the trust anchor alike. The critical extensions Beryl does
# process are still accepted, and an extension Beryl does not know is
# accepted when it is not critical.
private module PolicyConstraintsChain
  alias Certificates = Beryl::Certificates
  alias V1 = Beryl::Crypto::V1

  BASIC_CONSTRAINTS        = "2.5.29.19"
  KEY_USAGE                = "2.5.29.15"
  EXTENDED_KEY_USAGE       = "2.5.29.37"
  SUBJECT_KEY_IDENTIFIER   = "2.5.29.14"
  AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
  SUBJECT_ALTERNATIVE_NAME = "2.5.29.17"
  NAME_CONSTRAINTS         = "2.5.29.30"
  CERTIFICATE_POLICIES     = "2.5.29.32"
  POLICY_CONSTRAINTS       = "2.5.29.36"
  ANY_POLICY               = "2.5.29.32.0"
  # A private-arc extension Beryl knows nothing about.
  UNKNOWN_EXTENSION = "1.3.6.1.4.1.55555.1"

  ROOT_NAME         = "Policy Root CA"
  INTERMEDIATE_NAME = "Policy Intermediate CA"

  # policyConstraints with requireExplicitPolicy 0: every certificate from
  # this one down must carry an acceptable policy.
  def self.require_explicit_policy : Bytes
    DerWriter.sequence(DerWriter.element(0x80_u8, Bytes[0]))
  end

  # certificatePolicies holding anyPolicy alone.
  def self.any_policy : Bytes
    DerWriter.sequence(DerWriter.sequence(DerWriter.object_identifier(ANY_POLICY)))
  end

  # nameConstraints permitting the dNSName localhost.
  def self.permit_localhost : Bytes
    DerWriter.sequence(DerWriter.element(0xA0_u8, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))))
  end

  # An extension holding NULL under UNKNOWN_EXTENSION.
  def self.unknown_extension(is_critical : Bool) : Bytes
    TestCertificateAuthority.extension(UNKNOWN_EXTENSION, is_critical, DerWriter.element(0x05_u8, Bytes.empty))
  end

  # The chain root, intermediate, leaf for localhost. Each carries its usual
  # basic constraints, key usage and key identifiers, then the extensions
  # given for it.
  def self.build(list_of_intermediate_extensions : Array(Bytes), *, list_of_leaf_extensions : Array(Bytes) = [] of Bytes,
                 list_of_root_extensions : Array(Bytes) = [] of Bytes) : {Certificates::Certificate, Certificates::Certificate, Certificates::Certificate}
    root_key = V1::P256::PrivateKey.generate
    root_public_key_info = TestCertificateAuthority.p256_public_key_info(root_key.public_key)
    root_key_identifier = TestCertificateAuthority.key_identifier(root_public_key_info)
    root_extensions = [
      TestCertificateAuthority.extension(BASIC_CONSTRAINTS, true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
      TestCertificateAuthority.extension(KEY_USAGE, true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
      TestCertificateAuthority.extension(SUBJECT_KEY_IDENTIFIER, false, DerWriter.octet_string(root_key_identifier)),
    ] + list_of_root_extensions
    root = TestCertificateAuthority.build(
      issuer_name: ROOT_NAME, subject_name: ROOT_NAME, subject_public_key_info: root_public_key_info,
      extensions: root_extensions, not_before: Time.utc - 1.day, not_after: Time.utc + 365.days, signer: root_key)

    intermediate_key = V1::P256::PrivateKey.generate
    intermediate_public_key_info = TestCertificateAuthority.p256_public_key_info(intermediate_key.public_key)
    intermediate_key_identifier = TestCertificateAuthority.key_identifier(intermediate_public_key_info)
    intermediate_extensions = [
      TestCertificateAuthority.extension(BASIC_CONSTRAINTS, true, DerWriter.sequence(DerWriter.element(0x01_u8, Bytes[0xFF]))),
      TestCertificateAuthority.extension(KEY_USAGE, true, DerWriter.element(0x03_u8, Bytes[1, 0x06])),
      TestCertificateAuthority.extension(SUBJECT_KEY_IDENTIFIER, false, DerWriter.octet_string(intermediate_key_identifier)),
      TestCertificateAuthority.extension(AUTHORITY_KEY_IDENTIFIER, false, DerWriter.sequence(DerWriter.element(0x80_u8, root_key_identifier))),
    ] + list_of_intermediate_extensions
    intermediate = TestCertificateAuthority.build(
      issuer_name: ROOT_NAME, subject_name: INTERMEDIATE_NAME, subject_public_key_info: intermediate_public_key_info,
      extensions: intermediate_extensions, not_before: Time.utc - 1.day, not_after: Time.utc + 365.days, signer: root_key)

    leaf_key = V1::P256::PrivateKey.generate
    leaf_extensions = [
      TestCertificateAuthority.extension(BASIC_CONSTRAINTS, true, DerWriter.element(0x30_u8, Bytes.empty)),
      TestCertificateAuthority.extension(KEY_USAGE, true, DerWriter.element(0x03_u8, Bytes[7, 0x80])),
      TestCertificateAuthority.extension(EXTENDED_KEY_USAGE, false, DerWriter.sequence(DerWriter.object_identifier(TestCertificateAuthority::SERVER_AUTHENTICATION))),
      TestCertificateAuthority.extension(AUTHORITY_KEY_IDENTIFIER, false, DerWriter.sequence(DerWriter.element(0x80_u8, intermediate_key_identifier))),
      TestCertificateAuthority.extension(SUBJECT_ALTERNATIVE_NAME, false, DerWriter.sequence(DerWriter.element(0x82_u8, "localhost".to_slice))),
    ] + list_of_leaf_extensions
    leaf = TestCertificateAuthority.build(
      issuer_name: INTERMEDIATE_NAME, subject_name: "localhost",
      subject_public_key_info: TestCertificateAuthority.p256_public_key_info(leaf_key.public_key),
      extensions: leaf_extensions, not_before: Time.utc - 1.day, not_after: Time.utc + 30.days, signer: intermediate_key)
    {root, intermediate, leaf}
  end

  def self.verify(root : Certificates::Certificate, intermediate : Certificates::Certificate, leaf : Certificates::Certificate) : Array(Certificates::Certificate)
    Certificates::ChainVerification.new(Certificates::TrustStore.new([root])).verify(leaf, [intermediate], identity: Certificates::ServiceIdentity.new("localhost"))
  end
end

private alias Chain = PolicyConstraintsChain

describe "policyConstraints (RFC 5280 §4.2.1.11)" do
  it "is not among the extensions Beryl understands when critical" do
    understood = Beryl::Certificates::Certificate::LIST_OF_UNDERSTOOD_EXTENSIONS
    understood.should_not contain(Beryl::Certificates::ObjectIdentifiers::POLICY_CONSTRAINTS)
    understood.size.should eq(9)
  end

  it "verifies the chain without the extension, the critical extensions Beryl processes included" do
    root, intermediate, leaf = Chain.build([
      TestCertificateAuthority.extension(Chain::CERTIFICATE_POLICIES, true, Chain.any_policy),
      TestCertificateAuthority.extension(Chain::NAME_CONSTRAINTS, true, Chain.permit_localhost),
    ])
    intermediate.has_unknown_critical_extension?.should be_false
    intermediate.list_of_extensions.count(&.is_critical).should eq(4)

    Chain.verify(root, intermediate, leaf).should eq([leaf, intermediate, root])
  end

  it "refuses a chain whose intermediate carries a critical policyConstraints, as an unknown critical extension" do
    root, intermediate, leaf = Chain.build([
      TestCertificateAuthority.extension(Chain::CERTIFICATE_POLICIES, true, Chain.any_policy),
      TestCertificateAuthority.extension(Chain::POLICY_CONSTRAINTS, true, Chain.require_explicit_policy),
    ])
    intermediate.policy_constraints.should eq(Beryl::Certificates::PolicyConstraints.new(0_i64, nil))
    intermediate.has_unknown_critical_extension?.should be_true

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.reason.should eq(Beryl::Certificates::FailureReason::NoTrustedPath)
    error.message.should eq("no path from CN=localhost to a trust anchor passed every check: " \
                            "the intermediate CN=#{Chain::INTERMEDIATE_NAME}: an unknown critical extension")
  end

  it "still refuses a non-critical policyConstraints, which RFC 5280 requires critical" do
    root, intermediate, leaf = Chain.build([
      TestCertificateAuthority.extension(Chain::POLICY_CONSTRAINTS, false, Chain.require_explicit_policy),
    ])
    intermediate.has_unknown_critical_extension?.should be_false

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.reason.should eq(Beryl::Certificates::FailureReason::NoTrustedPath)
    error.message.should eq("no path from CN=localhost to a trust anchor passed every check: " \
                            "the intermediate CN=#{Chain::INTERMEDIATE_NAME}: policy constraints are not critical (RFC 5280 §4.2.1.11)")
  end
  it "refuses a leaf that carries a critical policyConstraints, as an unknown critical extension" do
    root, intermediate, leaf = Chain.build([] of Bytes, list_of_leaf_extensions: [
      TestCertificateAuthority.extension(Chain::POLICY_CONSTRAINTS, true, Chain.require_explicit_policy),
    ])

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.reason.should eq(Beryl::Certificates::FailureReason::LeafProfileViolation)
    error.message.should eq("the leaf CN=localhost: an unknown critical extension")
  end

  it "refuses a trust anchor that carries a critical policyConstraints, as an unknown critical extension" do
    root, intermediate, leaf = Chain.build([] of Bytes, list_of_root_extensions: [
      TestCertificateAuthority.extension(Chain::POLICY_CONSTRAINTS, true, Chain.require_explicit_policy),
    ])

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.reason.should eq(Beryl::Certificates::FailureReason::NoTrustedPath)
    error.message.should eq("no path from CN=localhost to a trust anchor passed every check: " \
                            "the anchor CN=#{Chain::ROOT_NAME}: an unknown critical extension")
  end
end

describe "an extension Beryl does not know (RFC 5280 §4.2)" do
  it "is accepted on the leaf and an intermediate when not critical" do
    root, intermediate, leaf = Chain.build([Chain.unknown_extension(false)], list_of_leaf_extensions: [Chain.unknown_extension(false)])

    Chain.verify(root, intermediate, leaf).should eq([leaf, intermediate, root])
  end

  it "refuses the leaf when critical" do
    root, intermediate, leaf = Chain.build([] of Bytes, list_of_leaf_extensions: [Chain.unknown_extension(true)])

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.reason.should eq(Beryl::Certificates::FailureReason::LeafProfileViolation)
    error.message.should eq("the leaf CN=localhost: an unknown critical extension")
  end

  it "refuses an intermediate when critical" do
    root, intermediate, leaf = Chain.build([Chain.unknown_extension(true)])

    error = expect_raises(Beryl::Certificates::VerificationFailed) { Chain.verify(root, intermediate, leaf) }
    error.message.should eq("no path from CN=localhost to a trust anchor passed every check: " \
                            "the intermediate CN=#{Chain::INTERMEDIATE_NAME}: an unknown critical extension")
  end
end
