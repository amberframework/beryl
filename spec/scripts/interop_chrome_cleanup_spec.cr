require "../spec_helper"

describe "InteropChromeCleanup" do
  describe ".wait_for_exit_or_kill" do
    it "passes its Ruby regression tests for immediate exit, delayed exit, exact deadline, and persistent survivors" do
      output = IO::Memory.new
      error_output = IO::Memory.new
      status = Process.run(
        "ruby",
        ["scripts/interop/chrome_cleanup_test.rb"],
        output: output,
        error: error_output,
      )
      status.success?.should be_true, "ruby chrome_cleanup_test.rb failed:\n#{output}\n#{error_output}"
      output.to_s.strip.should eq("chrome_cleanup_test: 4 cases ok")
    end
  end
end
