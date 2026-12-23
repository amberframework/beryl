require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias Kind = Beryl::Certificates::GeneralName::Kind

private def constrain(*, permitted : Array({Kind, String})? = nil, excluded : Array({Kind, String})? = nil) : Certificates::NameConstraints
  Certificates::NameConstraints.new(
    permitted.try(&.map { |kind, text| Certificates::GeneralName.new(kind, text.to_slice) }),
    excluded.try(&.map { |kind, text| Certificates::GeneralName.new(kind, text.to_slice) }),
    false)
end

# A certificate with the common name "leaf" and one alternative name for
# each {tag, text}: 0x81 a mailbox, 0x82 a host name, 0x86 a URI.
private def build_named(list_of_names : Array({UInt8, String}), subject : Bytes? = nil) : Certificates::Certificate
  key, public_key_info = TestCertificateAuthority.generate_key(TestCertificateAuthority::KeyKind::P256)
  names = DerWriter.element(0x30_u8, DerWriter.concat(list_of_names.map { |tag, text| DerWriter.element(tag, text.to_slice) }))
  TestCertificateAuthority.build(
    issuer_name: "Names", subject_name: "leaf", subject: subject, subject_public_key_info: public_key_info,
    extensions: [TestCertificateAuthority.extension("2.5.29.17", false, names)],
    not_before: Time.utc - 1.day, not_after: Time.utc + 1.day, signer: key)
end

private def violation(constraints : Certificates::NameConstraints, list_of_names : Array({UInt8, String})) : String?
  Certificates::NameConstraintCheck.new(1_000_i64).violation(constraints, build_named(list_of_names))
end

# What it costs to read the directory name "leaf", 17 bytes with one
# relative name, for the first certificate of a check.
SUBJECT_READING_COST = 400_u64 + 25 * 17 + 400

describe Certificates::NameConstraintCheck do
  describe "#violation" do
    it "allows names inside the permitted subtrees and outside the excluded ones" do
      violation(constrain(permitted: [{Kind::DomainName, "Example.com"}], excluded: [{Kind::DomainName, "bad.example.com"}]),
        [{0x82_u8, "EXAMPLE.com"}, {0x82_u8, "*.www.example.com"}]).should be_nil
      violation(constrain(permitted: [{Kind::ElectronicMailAddress, "Mail.test"}, {Kind::ElectronicMailAddress, ".Sub.test"}, {Kind::ElectronicMailAddress, "One@only.test"}]),
        [{0x81_u8, "x@mail.TEST"}, {0x81_u8, "y@a.sub.test"}, {0x81_u8, "One@ONLY.test"}]).should be_nil
      violation(constrain(permitted: [{Kind::UniformResourceIdentifier, "Host.test"}, {Kind::UniformResourceIdentifier, ".Dom.test"}]),
        [{0x86_u8, "https://user@host.TEST:1/p"}, {0x86_u8, "x://a.dom.test"}]).should be_nil
    end

    context "at the boundary: a name equal to a subtree, or one label below it" do
      it "lies inside the subtree" do
        {"example.com", "a.example.com", "*.example.com"}.each do |name|
          violation(constrain(permitted: [{Kind::DomainName, "example.com"}]), [{0x82_u8, name}]).should be_nil
          violation(constrain(excluded: [{Kind::DomainName, "example.com"}]), [{0x82_u8, name}])
            .should eq(%(the DomainName "#{name}" is excluded by the name constraints))
        end
        # A wildcard stands for the names one label below, too.
        violation(constrain(excluded: [{Kind::DomainName, "a.example.com"}]), [{0x82_u8, "*.example.com"}])
          .should eq(%(the DomainName "*.example.com" is excluded by the name constraints))
      end
    end

    context "just past the boundary: a name that only looks as if it were inside" do
      it "lies outside the subtree" do
        {
          {Kind::DomainName, "example.com", 0x82_u8, "badexample.com"},
          {Kind::DomainName, "example.com", 0x82_u8, "com"},
          {Kind::DomainName, "a.example.com", 0x82_u8, "*.example.com"},
          {Kind::ElectronicMailAddress, "mail.test", 0x81_u8, "x@a.mail.test"},
          {Kind::ElectronicMailAddress, ".mail.test", 0x81_u8, "x@mail.test"},
          {Kind::ElectronicMailAddress, "One@mail.test", 0x81_u8, "one@mail.test"},
          {Kind::UniformResourceIdentifier, "host.test", 0x86_u8, "https://a.host.test/"},
          {Kind::UniformResourceIdentifier, ".host.test", 0x86_u8, "https://host.test/"},
        }.each do |kind, constraint, tag, name|
          violation(constrain(permitted: [{kind, constraint}]), [{tag, name}])
            .should eq(%(the #{kind} "#{name}" is outside the permitted name constraints))
        end
      end
    end

    it "prints a hostile name on one line, in every message" do
      hostile = "a\nOK \e[2J"
      printed = "a\\0AOK \\1B[2J"
      violation(constrain(excluded: [{Kind::UniformResourceIdentifier, "h.test"}]), [{0x86_u8, "x://h.test/#{hostile}"}])
        .should eq(%(the UniformResourceIdentifier "x://h.test/#{printed}" is excluded by the name constraints))
      violation(constrain(permitted: [{Kind::UniformResourceIdentifier, "h.test"}]), [{0x86_u8, "x://i.test/#{hostile}"}])
        .should eq(%(the UniformResourceIdentifier "x://i.test/#{printed}" is outside the permitted name constraints))
      violation(constrain(excluded: [{Kind::DomainName, "h.test"}]), [{0x82_u8, hostile}])
        .should eq(%(the DomainName "#{printed}" is malformed and cannot be checked against the name constraints))
      violation(constrain(excluded: [{Kind::DomainName, "h.test"}]), [{0x82_u8, "b" * 600}])
        .should eq(%(the DomainName "#{"b" * 512}"... (cut, 600 bytes) is malformed and cannot be checked against the name constraints))
    end

    it "reads names and constraints once and decides a pair once" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      check = Certificates::NameConstraintCheck.new(1_000_i64, budget)
      certificate = build_named([{0x82_u8, "www.a.test"}, {0x81_u8, "me@a.test"}])
      certificate.subject.encoded.size.should eq(17)
      first = constrain(permitted: [{Kind::DomainName, "a.test"}], excluded: [{Kind::DomainName, "bad.a.test"}])

      check.violation(first, certificate).should be_nil
      # The pair; both constraints and all three names read; three names
      # looked at; the host name against 10 and 6 bytes of constraint.
      cost = 100_u64 + (400 + 25 * 6) + (400 + 25 * 10) + SUBJECT_READING_COST + (400 + 25 * 10) + (400 + 25 * 9) + 3 * 10 + (60 + 2) + (60 + 1)
      budget.spent_unit_count.should eq(cost)

      check.violation(first, certificate).should be_nil
      budget.spent_unit_count.should eq(cost + 100)

      # Another issuer's constraints: the names are not read again.
      check.violation(constrain(excluded: [{Kind::ElectronicMailAddress, "b.test"}]), certificate).should be_nil
      budget.spent_unit_count.should eq(cost + 100 + 100 + (400 + 25 * 6) + 3 * 10 + (60 + 1))
    end

    it "charges each relative name of a directory name, read or compared" do
      list_of_attributes = {"2.5.4.10", "2.5.4.11"}.map do |type|
        DerWriter.element(0x31_u8, DerWriter.sequence(DerWriter.object_identifier(type), DerWriter.element(0x0c_u8, "x".to_slice)))
      end
      encoded = DerWriter.element(0x30_u8, DerWriter.concat(list_of_attributes.to_a))
      directory_name = Certificates::DistinguishedName.read(Beryl::Encoding::DER::Reader.new(encoded))
      constraint = Certificates::GeneralName.new(Kind::DirectoryName, encoded, directory_name)
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      check = Certificates::NameConstraintCheck.new(1_000_i64, budget)

      check.violation(Certificates::NameConstraints.new([constraint], nil, false), build_named([{0x82_u8, "a.test"}], encoded)).should be_nil

      reading_cost = 400_u64 + 25 * encoded.size + 2 * 400
      budget.spent_unit_count.should eq(100 + 2 * reading_cost + (400 + 25 * 6) + 2 * 10 + (60 + encoded.size // 4 + 2 * 20))
    end

    it "charges for the name it prints" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      check = Certificates::NameConstraintCheck.new(1_000_i64, budget)
      check.violation(constrain(excluded: [{Kind::DomainName, "a.test"}]), build_named([{0x82_u8, "a.test"}])).should_not be_nil
      budget.spent_unit_count.should eq(100 + (400 + 25 * 6) + SUBJECT_READING_COST + (400 + 25 * 6) + 2 * 10 + (60 + 1) + 20_000)
    end
  end

  describe ".malformed_reason" do
    it "accepts well-formed subtrees" do
      Certificates::NameConstraintCheck.malformed_reason(constrain(permitted: [{Kind::DomainName, ""}, {Kind::ElectronicMailAddress, ".a.test"}])).should be_nil
    end

    it "prints a hostile constraint on one line" do
      {
        {Kind::DomainName, "a dNSName constraint %s is not a host name"},
        {Kind::ElectronicMailAddress, "an rfc822Name constraint %s is malformed"},
        {Kind::UniformResourceIdentifier, "a URI constraint %s is not a host or domain"},
      }.each do |kind, message|
        Certificates::NameConstraintCheck.malformed_reason(constrain(excluded: [{kind, "a\nb"}])).should eq(message % %("a\\0Ab"))
        Certificates::NameConstraintCheck.malformed_reason(constrain(excluded: [{kind, "c" * 600}]))
          .should eq(message % %("#{"c" * 512}"... (cut, 600 bytes)))
      end
    end
  end
end
