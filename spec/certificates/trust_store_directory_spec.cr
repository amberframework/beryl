require "../spec_helper"
require "file_utils"
require "log/spec"

private alias TrustStore = Beryl::Certificates::TrustStore

# Three roots made once for the whole file; each is a distinct anchor.
private ROOT_PEMS = ["Directory Root A", "Directory Root B", "Directory Root C"].map do |common_name|
  TestCertificateAuthority::Authority.new(common_name).certificate.to_pem
end

# Yields a new, empty directory and removes it, with what it holds, after
# the block.
private def with_directory(&)
  directory = Path[File.tempname("beryl-trust-directory")]
  Dir.mkdir(directory)
  begin
    yield directory
  ensure
    FileUtils.rm_rf(directory.to_s)
  end
end

# The DER of every anchor in *store*, in order.
private def anchors_of(store : TrustStore) : Array(Bytes)
  store.list_of_certificates.map(&.encoded)
end

# *text* followed by comment lines (text outside a PEM block, which the
# reader ignores) to exactly *bytesize* bytes.
private def padded_to(text : String, bytesize : Int32) : String
  padding = bytesize - text.bytesize
  raise "#{text.bytesize} bytes of text do not fit in #{bytesize}" if padding < 0
  text + ("#" * padding)
end

# A valid OpenSSL-style hashed entry name for *index* (eight lowercase hex
# digits, a dot, and a sequence number).
private def hashed_name(index : Int32, sequence : Int32 = 0) : String
  "#{index.to_s(16).rjust(8, '0')}.#{sequence}"
end

describe Beryl::Certificates::TrustStore do
  describe ".from_directory" do
    it "reads hashed entries and symlinks, ignores stray *.pem/*.crt and README, and equals from_pem of the hashed entries joined" do
      with_directory do |directory|
        File.write(directory / "roots.pem", ROOT_PEMS[0] + ROOT_PEMS[1])
        File.write(directory / "third.crt", ROOT_PEMS[2])
        File.write(directory / "retired.pem", TestCertificateAuthority::Authority.new("Retired Root").certificate.to_pem)
        File.write(directory / "retired.crt", TestCertificateAuthority::Authority.new("Retired CRT Root").certificate.to_pem)
        File.symlink("roots.pem", directory / "5ad8a5d6.0")
        File.symlink("third.crt", directory / "5ad8a5d6.1")
        File.write(directory / "README", "This directory holds roots.\n" + ROOT_PEMS[0])

        store = TrustStore.from_directory(directory)
        joined = %w[5ad8a5d6.0 5ad8a5d6.1].join("\n") { |name| File.read(directory / name) }
        anchors_of(store).should eq(anchors_of(TrustStore.from_pem(joined)))
        anchors_of(store).should eq(ROOT_PEMS.map { |pem| TrustStore.from_pem(pem).list_of_certificates.first.encoded })
        TrustStore.from_directory(directory.to_s).size.should eq(3)
      end
    end

    it "gives an empty store for an empty directory" do
      with_directory do |directory|
        TrustStore.from_directory(directory).size.should eq(0)
      end
    end

    it "gives an empty store for a directory that holds only unhashed or non-hash files" do
      with_directory do |directory|
        File.write(directory / "README", ROOT_PEMS[0])
        File.write(directory / "retired.pem", ROOT_PEMS[0])
        File.write(directory / "retired.crt", ROOT_PEMS[1])
        File.write(directory / "roots.txt", ROOT_PEMS[0])
        File.write(directory / "roots.pem.bak", ROOT_PEMS[0])
        TrustStore.from_directory(directory).size.should eq(0)
      end
    end

    it "raises when the path is not a directory, does not exist, or contains a null byte" do
      with_directory do |directory|
        File.write(directory / "5ad8a5d6.0", ROOT_PEMS[0])
        expect_raises(Beryl::Certificates::Error, /cannot read the certificate directory/) do
          TrustStore.from_directory(directory / "5ad8a5d6.0")
        end
        expect_raises(Beryl::Certificates::Error, /cannot read the certificate directory/) do
          TrustStore.from_directory(directory / "absent")
        end
        expect_raises(Beryl::Certificates::Error, /cannot read the certificate directory: path contains a null byte/) do
          TrustStore.from_directory("#{directory}\0ignored")
        end
      end
    end

    context "hashed entries and symlinks" do
      it "reads only names of eight lowercase hex digits, a dot and digits, ignoring stray *.pem/*.crt and non-hash names" do
        with_directory do |directory|
          File.write(directory / "0a1b2c3d.0", ROOT_PEMS[0])
          File.write(directory / "0a1b2c3d.12", ROOT_PEMS[1])
          # Stray .pem/.crt, a CRL name, seven and nine hex digits, uppercase, no sequence number.
          {"retired.pem", "retired.crt", "0a1b2c3d.r0", "0a1b2c3.0", "0a1b2c3d4.0", "0A1B2C3E.0", "0a1b2c3d."}.each do |name|
            File.write(directory / name, ROOT_PEMS[2])
          end
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0] + ROOT_PEMS[1])))
        end
      end

      it "follows hashed symlinks and holds an anchor once when two hashed links point to the same target" do
        with_directory do |directory|
          File.write(directory / "root.pem", ROOT_PEMS[0])
          File.write(directory / "retired.pem", ROOT_PEMS[2])
          File.symlink("root.pem", directory / "0a1b2c3d.0")
          File.symlink("root.pem", directory / "0a1b2c3d.1")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
        end
      end

      it "matches from_pem with a matching largest_text_bytesize when multiple valid files cross 4 MiB together" do
        with_directory do |directory|
          list_of_names = (0...5).map do |index|
            name = hashed_name(index)
            File.write(directory / name, padded_to(ROOT_PEMS[index % ROOT_PEMS.size], TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE))
            name
          end
          joined = list_of_names.join("\n") { |name| File.read(directory / name) }
          joined.bytesize.should be > Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE

          store = TrustStore.from_directory(directory)
          anchors_of(store).should eq(anchors_of(TrustStore.from_pem(joined, largest_text_bytesize: joined.bytesize)))
          store.size.should eq(3)
          expect_raises(Beryl::Certificates::MalformedCertificate, /the limit is #{Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE}/) do
            TrustStore.from_pem(joined)
          end
        end
      end
    end

    context "files that hold no certificate" do
      {
        "interior padding"       => "AA=A",
        "split interior padding" => "AA=\r\n\tA",
        "leading padding"        => "=AAA",
        "excess padding"         => "A===",
        "missing padding"        => "AA",
        "a short final group"    => "AAAAA",
        "nonzero padding bits"   => "AB==",
        "an invalid character"   => "AA!A",
        "an embedded null byte"  => "AA\0A",
        "an invalid UTF-8 byte"  => "AA\xffA",
        "a URL-safe character"   => "AA_A",
        "a missing body"         => "",
        "a blank body"           => " \t\r\n\t",
      }.each do |description, body|
        it "records the file with #{description} as malformed and keeps only the two neighboring anchors" do
          with_directory do |directory|
            path = directory / "00000002.0"
            malformed = ROOT_PEMS[1] + "-----BEGIN CERTIFICATE-----\n#{body}\n-----END CERTIFICATE-----\n"
            File.write(directory / "00000001.0", ROOT_PEMS[0])
            File.write(path, malformed)
            File.write(directory / "00000003.0", ROOT_PEMS[2])

            expected = anchors_of(TrustStore.from_pem(ROOT_PEMS[0] + ROOT_PEMS[2]))
            Log.capture("beryl.certificates", :debug) do |logs|
              anchors_of(TrustStore.from_directory(directory)).should eq(expected)
              error = expect_raises(Beryl::Certificates::MalformedCertificate, "the PEM text is malformed") do
                TrustStore.from_pem(malformed)
              end
              logs.next(:debug, "skipped #{path}: #{error.message}")
              recorded = logs.entry.exception.should be_a(Beryl::Certificates::MalformedCertificate)
              recorded.message.should eq("#{path}: #{error.message}")
              logs.empty
            end
          end
        end
      end

      it "names the file for malformed DER but keeps its independently decoded anchors" do
        with_directory do |directory|
          path = directory / "00000001.0"
          File.write(path, ROOT_PEMS[0] + "-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n")
          Log.capture("beryl.certificates", :debug) do |logs|
            anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
            logs.next(:debug, /skipped a trust anchor in .*00000001\.0: the certificate is malformed/)
            recorded = logs.entry.exception.should be_a(Beryl::Certificates::MalformedCertificate)
            logs.entry.message.should eq("skipped a trust anchor in #{recorded.message}")
            logs.empty
          end
        end
      end

      it "takes nothing from a PEM of another label, a binary file, or an empty file, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", Beryl::Encoding::PEM.encode(Bytes.new(48, 7_u8), label: "PRIVATE KEY"))
          File.write(directory / "00000003.0", Bytes[0x30, 0x82, 0x01, 0x00, 0xFF, 0x00, 0x0A])
          File.write(directory / "00000004.0", "")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
        end
      end

      it "skips a file whole when one of its blocks is malformed, the good roots before it included" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", ROOT_PEMS[1] + ROOT_PEMS[2] + "-----BEGIN CERTIFICATE-----\nMIIB\n")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
          # from_pem refuses the same text whole.
          expect_raises(Beryl::Certificates::MalformedCertificate) { TrustStore.from_pem(File.read(directory / "00000002.0")) }
        end
      end

      it "skips a file whose PEM is malformed, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", "-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----\n")
          File.write(directory / "00000003.0", "-----BEGIN CERTIFICATE-----\nMIIB\n")
          File.write(directory / "00000004.0", ROOT_PEMS[1])
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0] + ROOT_PEMS[1])))
        end
      end
    end

    context "links and entries that are not regular files" do
      it "follows a hashed link to a certificate outside the directory, as Debian's /etc/ssl/certs needs" do
        with_directory do |outside|
          File.write(outside / "elsewhere.crt", ROOT_PEMS[1])
          with_directory do |directory|
            File.write(directory / "00000002.0", ROOT_PEMS[0])
            File.symlink((outside / "elsewhere.crt").to_s, directory / "00000001.0")
            File.symlink("../#{outside.basename}/elsewhere.crt", directory / "00000001.1")
            anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[1] + ROOT_PEMS[0])))
          end
        end
      end

      it "skips a hashed link outside the directory to a device or to another directory" do
        with_directory do |outside|
          with_directory do |directory|
            File.write(directory / "00000001.0", ROOT_PEMS[0])
            File.symlink("/dev/zero", directory / "00000002.0")
            File.symlink(outside.to_s, directory / "00000003.0")
            Dir.mkdir(directory / "00000004.0")
            anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
          end
        end
      end

      it "skips a hashed link that dangles and a symlink loop, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.symlink("absent.pem", directory / "00000002.0")
          File.symlink("00000004.0", directory / "00000003.0")
          File.symlink("00000003.0", directory / "00000004.0")
          File.symlink("0a1b2c3d.0", directory / "0a1b2c3d.0")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
        end
      end
    end

    context "names that cannot be opened, or open to something other than a file" do
      it "skips a FIFO, and a hashed link to one, without waiting for a writer" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          Process.run("mkfifo", [(directory / "00000002.0").to_s]).success?.should be_true
          File.symlink("00000002.0", directory / "0a1b2c3d.0")
          result = Channel(Array(Bytes) | Exception).new(1)
          spawn do
            result.send(anchors_of(TrustStore.from_directory(directory)))
          rescue error
            result.send(error)
          end
          select
          when anchors = result.receive
            raise anchors if anchors.is_a?(Exception)
            anchors.should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
          when timeout(10.seconds)
            fail "from_directory waited on a FIFO"
          end
        end
      end

      it "skips a hashed file this process may not read, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", ROOT_PEMS[1])
          File.chmod(directory / "00000002.0", 0o000)
          # A process with root's privileges reads it all the same.
          expected = File::Info.readable?(directory / "00000002.0") ? ROOT_PEMS[0] + ROOT_PEMS[1] : ROOT_PEMS[0]
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(expected)))
        end
      end
    end

    context "at the boundary: limits at their smallest, default, raised, and Int32::MAX values" do
      it "takes 1 for each limit" do
        with_directory do |directory|
          File.write(directory / "00000001.0", "#")
          TrustStore.from_directory(directory, largest_file_count: 1, largest_file_bytesize: 1, largest_total_bytesize: 1).size.should eq(0)
        end
      end

      it "takes Int32::MAX for every limit" do
        with_directory do |directory|
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", ROOT_PEMS[1])
          TrustStore.from_directory(directory, largest_file_count: Int32::MAX, largest_file_bytesize: Int32::MAX,
            largest_total_bytesize: Int32::MAX).size.should eq(2)
        end
      end

      it "reads LARGEST_DIRECTORY_FILE_COUNT (1,024) hashed entries, ignoring stray *.pem and README" do
        TrustStore::LARGEST_DIRECTORY_FILE_COUNT.should eq(1_024)
        with_directory do |directory|
          File.write(directory / hashed_name(0), ROOT_PEMS[0])
          (1...TrustStore::LARGEST_DIRECTORY_FILE_COUNT).each do |index|
            File.write(directory / hashed_name(index), "")
          end
          # Unhashed names are not counted.
          File.write(directory / "README", "")
          File.write(directory / "retired.pem", ROOT_PEMS[1])
          TrustStore.from_directory(directory).size.should eq(1)
        end
      end

      it "reads a directory at a lowered file-count limit" do
        with_directory do |directory|
          File.write(directory / "root-a.pem", ROOT_PEMS[0])
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", ROOT_PEMS[1])
          File.symlink("root-a.pem", directory / "0a1b2c3d.0")
          TrustStore.from_directory(directory, largest_file_count: 3).size.should eq(2)
        end
      end

      it "reads a hashed file of LARGEST_DIRECTORY_FILE_BYTESIZE (1 MiB) and a file through a hashed link at a lowered limit" do
        TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE.should eq(1_048_576)
        with_directory do |directory|
          File.write(directory / "00000001.0", padded_to(ROOT_PEMS[0], TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE))
          TrustStore.from_directory(directory).size.should eq(1)
        end
        with_directory do |directory|
          File.write(directory / "big.txt", padded_to(ROOT_PEMS[0], 4_001))
          File.symlink("big.txt", directory / "0a1b2c3d.0")
          TrustStore.from_directory(directory, largest_file_bytesize: 4_001).size.should eq(1)
        end
      end

      it "reads a valid PEM file larger than PEM's 4 MiB default when largest_file_bytesize is raised, matching from_pem at the same limit" do
        above_pem_default = Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE + 1
        above_pem_default.should eq(4_194_305)
        large_text = padded_to(ROOT_PEMS[0], above_pem_default)
        with_directory do |directory|
          File.write(directory / "00000001.0", large_text)
          store = TrustStore.from_directory(directory, largest_file_bytesize: above_pem_default)
          anchors_of(store).should eq(anchors_of(TrustStore.from_pem(large_text, largest_text_bytesize: above_pem_default)))
          expect_raises(Beryl::Certificates::MalformedCertificate, /the limit is #{Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE}/) do
            TrustStore.from_pem(large_text)
          end
        end
      end

      it "reads bounded files at the exact limit and at Int32::MAX without descriptor read buffering" do
        # Verify Crystal's String.new(capacity) storage accepts Int32::MAX (unlike String::Builder).
        String.check_capacity_in_bounds(Int32::MAX)
        with_directory do |directory|
          path = directory / "00000001.0"
          exact_payload = "A" * 100
          File.write(path, exact_payload)
          # Exact limit with reported_size matching length, understated to 50, and understated to 0.
          {100_i64, 50_i64, 0_i64}.each do |reported|
            File.open(path, "r") do |file|
              file.read_buffering?.should be_true
              TrustStore.read_bounded_file(file, directory, path, reported, 100, 100_i64, 100).should eq(exact_payload)
              file.read_buffering?.should be_false
              {% if flag?(:unix) %}
                LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(100)
              {% end %}
            end
          end

          # Remaining aggregate allowance of 0 accepts a truly empty file.
          empty_path = directory / "00000002.0"
          File.write(empty_path, "")
          File.open(empty_path, "r") do |file|
            TrustStore.read_bounded_file(file, directory, empty_path, 0_i64, 100, 0_i64, 100).should eq("")
            {% if flag?(:unix) %}
              LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(0)
            {% end %}
          end

          # Largest representable Int32 limit works on both exact-size and chunked (reported_size: 0) paths.
          root_path = directory / "00000003.0"
          File.write(root_path, ROOT_PEMS[0])
          {ROOT_PEMS[0].bytesize.to_i64, 0_i64}.each do |reported|
            File.open(root_path, "r") do |file|
              TrustStore.read_bounded_file(file, directory, root_path, reported, Int32::MAX, Int32::MAX.to_i64, Int32::MAX).should eq(ROOT_PEMS[0])
              {% if flag?(:unix) %}
                LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(ROOT_PEMS[0].bytesize)
              {% end %}
            end
          end
        end
      end

      it "reads hashed files whose sizes add up exactly to largest_total_bytesize (including a trailing 0-byte file)" do
        TrustStore::LARGEST_DIRECTORY_TOTAL_BYTESIZE.should eq(16 * 1_048_576)
        with_directory do |directory|
          File.write(directory / "00000001.0", padded_to(ROOT_PEMS[0], 3_000))
          File.write(directory / "00000002.0", padded_to(ROOT_PEMS[1], 3_000))
          File.write(directory / "00000003.0", "")
          TrustStore.from_directory(directory, largest_total_bytesize: 6_000).size.should eq(2)
        end
      end
    end

    context "just past the boundary: limits below 1, one past each cap, and growing files" do
      it "refuses a file truncated after the size check even if the remaining prefix is a valid anchor" do
        with_directory do |directory|
          path = directory / "00000001.0"
          File.write(path, ROOT_PEMS[0])
          reported = ROOT_PEMS[0].bytesize + 1
          File.open(path, "r") do |file|
            expect_raises(Beryl::Certificates::Error, "#{path} shrank") do
              TrustStore.read_bounded_file(file, directory, path, reported.to_i64, reported, reported.to_i64, reported)
            end
          end
        end
      end

      it "refuses 0 and -1 for each limit, naming the limit" do
        with_directory do |directory|
          File.write(directory / "00000001.0", "#")
          {0, -1}.each do |limit|
            expect_raises(Beryl::Certificates::Error, "largest_file_count must be at least 1, not #{limit}") do
              TrustStore.from_directory(directory, largest_file_count: limit)
            end
            expect_raises(Beryl::Certificates::Error, "largest_file_bytesize must be at least 1, not #{limit}") do
              TrustStore.from_directory(directory, largest_file_bytesize: limit)
            end
            expect_raises(Beryl::Certificates::Error, "largest_total_bytesize must be at least 1, not #{limit}") do
              TrustStore.from_directory(directory, largest_total_bytesize: limit)
            end
          end
        end
      end

      it "refuses 1,025 hashed entries at the default limit and one past a lowered limit" do
        with_directory do |directory|
          File.write(directory / hashed_name(0), ROOT_PEMS[0])
          (1..TrustStore::LARGEST_DIRECTORY_FILE_COUNT).each do |index|
            File.write(directory / hashed_name(index), "")
          end
          expect_raises(Beryl::Certificates::Error, /holds more than 1024 certificate files/) do
            TrustStore.from_directory(directory)
          end
        end
        with_directory do |directory|
          File.write(directory / "root-a.pem", ROOT_PEMS[0])
          File.write(directory / "00000001.0", ROOT_PEMS[0])
          File.write(directory / "00000002.0", ROOT_PEMS[1])
          File.symlink("root-a.pem", directory / "0a1b2c3d.0")
          expect_raises(Beryl::Certificates::Error, /holds more than 2 certificate files/) do
            TrustStore.from_directory(directory, largest_file_count: 2)
          end
        end
      end

      it "refuses a hashed file one byte past the default, lowered, or raised file-size limit" do
        with_directory do |directory|
          File.write(directory / "00000001.0", padded_to(ROOT_PEMS[0], TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE + 1))
          expect_raises(Beryl::Certificates::Error, /00000001\.0 has 1048577 bytes; the limit for a certificate file is 1048576/) do
            TrustStore.from_directory(directory)
          end
        end
        with_directory do |directory|
          File.write(directory / "big.txt", padded_to(ROOT_PEMS[0], 4_001))
          File.symlink("big.txt", directory / "0a1b2c3d.0")
          expect_raises(Beryl::Certificates::Error, /has 4001 bytes/) do
            TrustStore.from_directory(directory, largest_file_bytesize: 4_000)
          end
        end
        with_directory do |directory|
          above_pem_default = Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE + 1
          File.write(directory / "00000001.0", padded_to(ROOT_PEMS[0], above_pem_default))
          expect_raises(Beryl::Certificates::Error, /00000001\.0 has 4194305 bytes; the limit for a certificate file is 4194304/) do
            TrustStore.from_directory(directory, largest_file_bytesize: Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE)
          end
        end
      end

      it "refuses hashed files one byte past largest_total_bytesize and rejects oversized files before reading" do
        with_directory do |directory|
          File.write(directory / "00000001.0", padded_to(ROOT_PEMS[0], 3_000))
          File.write(directory / "00000002.0", padded_to(ROOT_PEMS[1], 3_000))
          expect_raises(Beryl::Certificates::Error, /pass 5999 bytes together/) do
            TrustStore.from_directory(directory, largest_total_bytesize: 5_999)
          end
        end
        # A 100 MiB sparse file with largest_file_bytesize: Int32::MAX and
        # largest_total_bytesize: 100 is refused from file.info.size before reading.
        with_directory do |directory|
          sparse_path = directory / "00000001.0"
          File.open(sparse_path, "w") { |file| file.truncate(100_i64 * 1024 * 1024) }
          expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
            TrustStore.from_directory(directory, largest_file_bytesize: Int32::MAX, largest_total_bytesize: 100)
          end
        end
      end

      it "disables descriptor read buffering and detects overflow via one extra byte at limit + 1" do
        with_directory do |directory|
          path = directory / "00000001.0"
          File.write(path, "#" * 101)
          # Exactly limit + 1 (101 bytes) with reported_size at 100, 50, and 0 (aggregate cap).
          {100_i64, 50_i64, 0_i64}.each do |reported|
            File.open(path, "r") do |file|
              file.read_buffering?.should be_true
              expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
                TrustStore.read_bounded_file(file, directory, path, reported, 1_000_000, 100_i64, 100)
              end
              file.read_buffering?.should be_false
              {% if flag?(:unix) %}
                LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(101)
              {% end %}
            end
          end

          # Remaining aggregate allowance of 0 refuses a 1-byte file after reading 1 byte.
          one_byte_path = directory / "00000002.0"
          File.write(one_byte_path, "#")
          File.open(one_byte_path, "r") do |file|
            expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
              TrustStore.read_bounded_file(file, directory, one_byte_path, 0_i64, 100, 0_i64, 100)
            end
            {% if flag?(:unix) %}
              LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(1)
            {% end %}
          end

          # Large (64 KiB) understated file stops at 101 bytes for both aggregate and per-file caps.
          large_path = directory / "00000003.0"
          File.write(large_path, "#" * 65_536)
          File.open(large_path, "r") do |file|
            file.read_buffering?.should be_true
            expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
              TrustStore.read_bounded_file(file, directory, large_path, 0_i64, 1_000_000, 100_i64, 100)
            end
            file.read_buffering?.should be_false
            {% if flag?(:unix) %}
              LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(101)
            {% end %}
          end
          File.open(large_path, "r") do |file|
            file.read_buffering?.should be_true
            expect_raises(Beryl::Certificates::Error, /00000003\.0 grew past 100 bytes while it was read/) do
              TrustStore.read_bounded_file(file, directory, large_path, 0_i64, 100, 1_000_000_i64, 1_000_000)
            end
            file.read_buffering?.should be_false
            {% if flag?(:unix) %}
              LibC.lseek(file.fd, 0, IO::Seek::Current.value).should eq(101)
            {% end %}
          end
        end
      end

      {% if flag?(:linux) %}
        it "catches a file whose size is not its length (/proc/self/maps) at both per-file and aggregate read-time caps" do
          with_directory do |directory|
            File.symlink("/proc/self/maps", directory / "00000002.0")
            File.info(directory / "00000002.0").size.should eq(0)
            # Per-file read-time cap (smaller than aggregate cap).
            expect_raises(Beryl::Certificates::Error, /00000002\.0 grew past 100 bytes while it was read/) do
              TrustStore.from_directory(directory, largest_file_bytesize: 100)
            end
            # Aggregate read-time cap when reported size understates available data.
            expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
              TrustStore.from_directory(directory, largest_file_bytesize: 1_000_000, largest_total_bytesize: 100)
            end
            # Remaining aggregate allowance after an earlier file.
            File.write(directory / "00000001.0", "#" * 50)
            expect_raises(Beryl::Certificates::Error, /pass 100 bytes together/) do
              TrustStore.from_directory(directory, largest_file_bytesize: 1_000_000, largest_total_bytesize: 100)
            end
            # Under both limits it is read, and holds no certificate.
            TrustStore.from_directory(directory).size.should eq(0)
          end
        end
      {% else %}
        pending "catches a file whose size is not its length (/proc/self/maps) at both per-file and aggregate read-time caps (Linux only; CI runs it)"
      {% end %}
    end
  end
end
