require "../spec_helper"

private alias Certificates = Beryl::Certificates
private alias V1 = Beryl::Crypto::V1

private def rsa_key(bit_count : Int32, exponent : UInt64) : V1::RSA::PublicKey
  modulus = Bytes.new(bit_count // 8, 0xFF_u8)
  V1::RSA::PublicKey.new(modulus, exponent)
end

describe Beryl::Certificates::WorkBudget do
  describe "#charge" do
    it "adds up the units taken" do
      budget = Certificates::WorkBudget.new(10_u64)
      budget.charge(3_u64)
      budget.charge(4_u64)
      budget.spent_unit_count.should eq(7_u64)
    end

    context "at the boundary: the last unit" do
      it "takes exactly the units left, and 0 units from a spent budget" do
        budget = Certificates::WorkBudget.new(10_u64)
        budget.charge(10_u64)
        budget.charge(0_u64)
        budget.spent_unit_count.should eq(10_u64)
        Certificates::WorkBudget.new(UInt64::MAX).tap(&.charge(UInt64::MAX)).spent_unit_count.should eq(UInt64::MAX)
      end
    end

    context "just past the boundary: one unit more" do
      it "raises Spent and leaves the count as it was" do
        budget = Certificates::WorkBudget.new(10_u64)
        budget.charge(9_u64)
        expect_raises(Certificates::WorkBudget::Spent, "9 of 10 work units used, and the next step needs 2") { budget.charge(2_u64) }
        expect_raises(Certificates::WorkBudget::Spent, "9 of 10 work units used, and the next step needs 18446744073709551615") { budget.charge(UInt64::MAX) }
        budget.spent_unit_count.should eq(9_u64)
      end
    end
  end

  describe "#charge_presented_bytes" do
    it "charges 40 units for each byte" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_presented_bytes(65_536_u32)
      budget.spent_unit_count.should eq(2_621_440_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        budget = Certificates::WorkBudget.new(2_621_440_u64)
        budget.charge_presented_bytes(65_536_u32)
        budget.spent_unit_count.should eq(2_621_440_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        budget = Certificates::WorkBudget.new(2_621_439_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 2621439 work units used, and the next step needs 2621440") { budget.charge_presented_bytes(65_536_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe "#charge_name_lookup" do
    it "charges 400 units and 10 for each byte" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_name_lookup(4_u32)
      budget.spent_unit_count.should eq(440_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        budget = Certificates::WorkBudget.new(440_u64)
        budget.charge_name_lookup(4_u32)
        budget.spent_unit_count.should eq(440_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        budget = Certificates::WorkBudget.new(439_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 439 work units used, and the next step needs 440") { budget.charge_name_lookup(4_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe "#charge_search_step" do
    it "charges 400 units and 1 for each byte" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_search_step(100_u32)
      budget.spent_unit_count.should eq(500_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        budget = Certificates::WorkBudget.new(500_u64)
        budget.charge_search_step(100_u32)
        budget.spent_unit_count.should eq(500_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        budget = Certificates::WorkBudget.new(499_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 499 work units used, and the next step needs 500") { budget.charge_search_step(100_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe "#charge_name_reading" do
    it "charges 400 units, 25 for each byte and 400 for each relative name, past 32 bits too" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_name_reading(UInt32::MAX, 2_u32)
      budget.spent_unit_count.should eq(107_374_183_575_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        budget = Certificates::WorkBudget.new(107_374_183_575_u64)
        budget.charge_name_reading(UInt32::MAX, 2_u32)
        budget.spent_unit_count.should eq(107_374_183_575_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        budget = Certificates::WorkBudget.new(107_374_183_574_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 107374183574 work units used, and the next step needs 107374183575") { budget.charge_name_reading(UInt32::MAX, 2_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe "#charge_name_comparison" do
    it "charges 60 units, 1 for each 4 bytes and 20 for each relative name" do
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_name_comparison(20_003_u32, 3_u32)
      budget.spent_unit_count.should eq(5120_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        budget = Certificates::WorkBudget.new(5120_u64)
        budget.charge_name_comparison(20_003_u32, 3_u32)
        budget.spent_unit_count.should eq(5120_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        budget = Certificates::WorkBudget.new(5119_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 5119 work units used, and the next step needs 5120") { budget.charge_name_comparison(20_003_u32, 3_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe "#charge_signature_check" do
    it "charges the key's cost and 3 units for each byte of the message" do
      public_key = V1::P256::PrivateKey.generate.public_key
      budget = Certificates::WorkBudget.new(UInt64::MAX)
      budget.charge_signature_check(public_key, 1_000_u32)
      budget.spent_unit_count.should eq(83_000_u64)
    end

    context "at the boundary: a budget of exactly those units" do
      it "takes them all" do
        public_key = V1::P256::PrivateKey.generate.public_key
        budget = Certificates::WorkBudget.new(83_000_u64)
        budget.charge_signature_check(public_key, 1_000_u32)
        budget.spent_unit_count.should eq(83_000_u64)
      end
    end

    context "just past the boundary: a budget one unit short" do
      it "raises Spent and takes none" do
        public_key = V1::P256::PrivateKey.generate.public_key
        budget = Certificates::WorkBudget.new(82_999_u64)
        expect_raises(Certificates::WorkBudget::Spent, "0 of 82999 work units used, and the next step needs 83000") { budget.charge_signature_check(public_key, 1_000_u32) }
        budget.spent_unit_count.should eq(0_u64)
      end
    end
  end

  describe ".signature_check_cost" do
    # {bits, exponent, units}: the price steps up after each 1,024 bits, and
    # the slower multiplication starts above 4,096.
    [
      {2_048, 3_u64, 22_400_u64},
      {2_048, 65_537_u64, 31_400_u64}, {2_056, 65_537_u64, 45_650_u64},
      {3_072, 65_537_u64, 45_650_u64}, {3_080, 65_537_u64, 65_600_u64},
      {4_096, 65_537_u64, 65_600_u64}, {4_104, 65_537_u64, 392_500_u64},
      {5_120, 65_537_u64, 392_500_u64}, {5_128, 65_537_u64, 455_200_u64},
      {6_144, 65_537_u64, 455_200_u64}, {6_152, 65_537_u64, 529_300_u64},
      {7_168, 65_537_u64, 529_300_u64}, {7_176, 65_537_u64, 614_800_u64},
      {8_192, 65_537_u64, 614_800_u64}, {8_192, 4_294_967_295_u64, 1_478_800_u64},
    ].each do |bit_count, exponent, unit_count|
      it "is #{unit_count} for an RSA key of #{bit_count} bits with the exponent #{exponent}" do
        Certificates::WorkBudget.signature_check_cost(rsa_key(bit_count, exponent)).should eq(unit_count)
      end
    end

    it "charges each other key type its own cost" do
      Certificates::WorkBudget.signature_check_cost(V1::P256::PrivateKey.generate.public_key).should eq(80_000_u64)
      Certificates::WorkBudget.signature_check_cost(V1::Ed25519::SigningKey.generate.verification_key).should eq(80_000_u64)
      Certificates::WorkBudget.signature_check_cost(V1::P384::PrivateKey.generate.public_key).should eq(250_000_u64)
      Certificates::WorkBudget.signature_check_cost(V1::MLDSA44::SigningKey.generate.verification_key).should eq(80_000_u64)
      Certificates::WorkBudget.signature_check_cost(V1::MLDSA65::SigningKey.generate.verification_key).should eq(110_000_u64)
      Certificates::WorkBudget.signature_check_cost(V1::MLDSA87::SigningKey.generate.verification_key).should eq(150_000_u64)
    end
  end
end

describe Beryl::TLS::CertificateVerifier do
  describe ".rejection_message_for" do
    it "says that the check ran out of its budget, for either side's chain" do
      failure = Certificates::VerificationFailed.new(Certificates::FailureReason::BudgetExceeded, "path building stopped at its budget: 100 signatures checked")
      Beryl::TLS::CertificateVerifier.rejection_message_for(failure, "client certificate")
        .should eq("the client certificate check ran out of its budget before it reached a verdict: path building stopped at its budget: 100 signatures checked")
    end

    it "says that the chain did not verify for every other reason" do
      Certificates::FailureReason.values.reject(&.budget_exceeded?).each do |reason|
        Beryl::TLS::CertificateVerifier.rejection_message_for(Certificates::VerificationFailed.new(reason, "why"), "certificate")
          .should eq("the certificate chain did not verify: why")
      end
    end
  end
end
