require "./spec_helper"

# CI's "Constant-time checks" job replays a failed timing check on a runner
# that selects the same code, and leaves SPLITS_512_BIT_OPERATIONS out of
# that comparison because only RSA's IFMA squaring reads it, and RSA's
# timing runs in a job of its own. If another file starts reading it, the
# replay must compare it too: this spec fails first.
describe "Beryl::Crypto::ProcessorFeatures::SPLITS_512_BIT_OPERATIONS" do
  it "is read only by RSA's IFMA multiplication" do
    source_root = Path[__DIR__].parent.join("src")
    list_of_readers = Dir.glob(source_root.join("**", "*.cr").to_s).select do |path|
      File.read(path).includes?("SPLITS_512_BIT_OPERATIONS")
    end.map { |path| Path[path].relative_to(source_root).to_s }.sort

    list_of_readers.should eq([
      "beryl/crypto/processor_features.cr",
      "beryl/crypto/v1/montgomery_multiplication_with_integer_fused_multiply_add.cr",
    ])
  end

  it "selects code that only RSA uses" do
    source_root = Path[__DIR__].parent.join("src")
    list_of_users = Dir.glob(source_root.join("**", "*.cr").to_s).select do |path|
      File.read(path).includes?("MontgomeryMultiplicationWithIntegerFusedMultiplyAdd")
    end.map { |path| Path[path].relative_to(source_root).to_s }.sort

    list_of_users.should eq([
      "beryl/crypto/v1/montgomery_multiplication_with_integer_fused_multiply_add.cr",
      "beryl/crypto/v1/rivest_shamir_adleman/private_key.cr",
      "beryl/crypto/v1/rivest_shamir_adleman/public_key.cr",
    ])
  end
end
