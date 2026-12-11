require "../spec_helper"
require "file_utils"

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

describe Beryl::Certificates::TrustStore do
  describe ".from_directory" do
    it "reads *.pem, *.crt and hashed links, skips a README, and equals from_pem of the files joined in name order" do
      with_directory do |directory|
        File.write(directory / "roots.pem", ROOT_PEMS[0] + ROOT_PEMS[1])
        File.write(directory / "third.crt", ROOT_PEMS[2])
        File.symlink("roots.pem", directory / "5ad8a5d6.0")
        File.symlink("third.crt", directory / "5ad8a5d6.1")
        File.write(directory / "README", "This directory holds roots.\n" + ROOT_PEMS[0])

        store = TrustStore.from_directory(directory)
        joined = %w(5ad8a5d6.0 5ad8a5d6.1 roots.pem third.crt).join { |name| File.read(directory / name) }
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

    it "gives an empty store for a directory that holds only files of other names" do
      with_directory do |directory|
        File.write(directory / "README", ROOT_PEMS[0])
        File.write(directory / "roots.txt", ROOT_PEMS[0])
        File.write(directory / "roots.pem.bak", ROOT_PEMS[0])
        TrustStore.from_directory(directory).size.should eq(0)
      end
    end

    it "raises when the path is not a directory, or does not exist" do
      with_directory do |directory|
        File.write(directory / "roots.pem", ROOT_PEMS[0])
        expect_raises(Beryl::Certificates::Error, /cannot read the certificate directory/) do
          TrustStore.from_directory(directory / "roots.pem")
        end
        expect_raises(Beryl::Certificates::Error, /cannot read the certificate directory/) do
          TrustStore.from_directory(directory / "absent")
        end
      end
    end

    context "hashed links" do
      it "reads names of eight lowercase hex digits, a dot and a sequence number, and no others" do
        with_directory do |directory|
          File.write(directory / "0a1b2c3d.0", ROOT_PEMS[0])
          File.write(directory / "0a1b2c3d.12", ROOT_PEMS[1])
          # A CRL name, seven and nine hex digits, uppercase, no sequence number.
          {"0a1b2c3d.r0", "0a1b2c3.0", "0a1b2c3d4.0", "0A1B2C3E.0", "0a1b2c3d."}.each do |name|
            File.write(directory / name, ROOT_PEMS[2])
          end
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0] + ROOT_PEMS[1])))
        end
      end

      it "holds once an anchor that a file and its hashed link both name" do
        with_directory do |directory|
          File.write(directory / "root.pem", ROOT_PEMS[0])
          File.symlink("root.pem", directory / "0a1b2c3d.0")
          File.symlink("root.pem", directory / "0a1b2c3d.1")
          TrustStore.from_directory(directory).size.should eq(1)
        end
      end
    end

    context "files that hold no certificate" do
      it "takes nothing from a *.pem of another label or a binary *.crt, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "root.pem", ROOT_PEMS[0])
          File.write(directory / "key.pem", Beryl::Encoding::PEM.encode(Bytes.new(48, 7_u8), label: "PRIVATE KEY"))
          File.write(directory / "binary.crt", Bytes[0x30, 0x82, 0x01, 0x00, 0xFF, 0x00, 0x0A])
          File.write(directory / "empty.crt", "")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
        end
      end

      it "skips a file whole when one of its blocks is malformed, the good roots before it included" do
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", ROOT_PEMS[1] + ROOT_PEMS[2] + "-----BEGIN CERTIFICATE-----\nMIIB\n")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
          # from_pem refuses the same text whole.
          expect_raises(Beryl::Certificates::MalformedCertificate) { TrustStore.from_pem(File.read(directory / "b.pem")) }
        end
      end

      it "skips a file whose PEM is malformed, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", "-----BEGIN CERTIFICATE-----\nnot base64 at all!\n-----END CERTIFICATE-----\n")
          File.write(directory / "c.pem", "-----BEGIN CERTIFICATE-----\nMIIB\n")
          File.write(directory / "d.pem", ROOT_PEMS[1])
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0] + ROOT_PEMS[1])))
        end
      end
    end

    context "links and entries that are not regular files" do
      it "follows a link to a certificate outside the directory, as Debian's /etc/ssl/certs needs" do
        with_directory do |outside|
          File.write(outside / "elsewhere.crt", ROOT_PEMS[1])
          with_directory do |directory|
            File.write(directory / "root.pem", ROOT_PEMS[0])
            File.symlink((outside / "elsewhere.crt").to_s, directory / "elsewhere.pem")
            File.symlink("../#{outside.basename}/elsewhere.crt", directory / "0a1b2c3d.0")
            anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[1] + ROOT_PEMS[0])))
          end
        end
      end

      it "skips a link outside the directory to a device or to another directory" do
        with_directory do |outside|
          with_directory do |directory|
            File.write(directory / "root.pem", ROOT_PEMS[0])
            File.symlink("/dev/zero", directory / "zero.pem")
            File.symlink(outside.to_s, directory / "0a1b2c3d.0")
            Dir.mkdir(directory / "subdirectory.crt")
            anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
          end
        end
      end

      it "skips a link that dangles and a symlink loop, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "root.pem", ROOT_PEMS[0])
          File.symlink("absent.pem", directory / "dangling.pem")
          File.symlink("loop-b.pem", directory / "loop-a.pem")
          File.symlink("loop-a.pem", directory / "loop-b.pem")
          File.symlink("0a1b2c3d.0", directory / "0a1b2c3d.0")
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(ROOT_PEMS[0])))
        end
      end
    end

    context "names that cannot be opened, or open to something other than a file" do
      it "skips a FIFO, and a link to one, without waiting for a writer" do
        with_directory do |directory|
          File.write(directory / "root.pem", ROOT_PEMS[0])
          Process.run("mkfifo", [(directory / "pipe.pem").to_s]).success?.should be_true
          File.symlink("pipe.pem", directory / "0a1b2c3d.0")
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

      it "skips a file this process may not read, and keeps the rest" do
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", ROOT_PEMS[1])
          File.chmod(directory / "b.pem", 0o000)
          # A process with root's privileges reads it all the same.
          expected = File::Info.readable?(directory / "b.pem") ? ROOT_PEMS[0] + ROOT_PEMS[1] : ROOT_PEMS[0]
          anchors_of(TrustStore.from_directory(directory)).should eq(anchors_of(TrustStore.from_pem(expected)))
        end
      end
    end

    context "at the boundary: limits at their smallest, default, raised, and Int32::MAX values" do
      it "takes 1 for each limit" do
        with_directory do |directory|
          File.write(directory / "one.pem", "#")
          TrustStore.from_directory(directory, largest_file_count: 1, largest_file_bytesize: 1, largest_total_bytesize: 1).size.should eq(0)
        end
      end

      it "takes Int32::MAX for every limit" do
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", ROOT_PEMS[1])
          TrustStore.from_directory(directory, largest_file_count: Int32::MAX, largest_file_bytesize: Int32::MAX,
            largest_total_bytesize: Int32::MAX).size.should eq(2)
        end
      end

      it "reads LARGEST_DIRECTORY_FILE_COUNT (1,024) certificate files, ignoring other names" do
        TrustStore::LARGEST_DIRECTORY_FILE_COUNT.should eq(1_024)
        with_directory do |directory|
          File.write(directory / "0000.pem", ROOT_PEMS[0])
          (1...TrustStore::LARGEST_DIRECTORY_FILE_COUNT).each do |index|
            File.write(directory / "#{index.to_s.rjust(4, '0')}.crt", "")
          end
          # Other names are not counted.
          File.write(directory / "README", "")
          TrustStore.from_directory(directory).size.should eq(1)
        end
      end

      it "reads a directory at a lowered file-count limit" do
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", ROOT_PEMS[1])
          File.symlink("a.pem", directory / "0a1b2c3d.0")
          TrustStore.from_directory(directory, largest_file_count: 3).size.should eq(2)
        end
      end

      it "reads a file of LARGEST_DIRECTORY_FILE_BYTESIZE (1 MiB) and a file through a link at a lowered limit" do
        TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE.should eq(1_048_576)
        with_directory do |directory|
          File.write(directory / "root.pem", padded_to(ROOT_PEMS[0], TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE))
          TrustStore.from_directory(directory).size.should eq(1)
        end
        with_directory do |directory|
          File.write(directory / "big.txt", padded_to(ROOT_PEMS[0], 4_001))
          File.symlink("big.txt", directory / "0a1b2c3d.0")
          TrustStore.from_directory(directory, largest_file_bytesize: 4_001).size.should eq(1)
        end
      end

      it "reads a valid PEM file larger than PEM's 4 MiB default when largest_file_bytesize is raised" do
        above_pem_default = Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE + 1
        above_pem_default.should eq(4_194_305)
        with_directory do |directory|
          File.write(directory / "large.pem", padded_to(ROOT_PEMS[0], above_pem_default))
          anchors_of(TrustStore.from_directory(directory, largest_file_bytesize: above_pem_default)).should eq(
            anchors_of(TrustStore.from_pem(ROOT_PEMS[0]))
          )
        end
      end

      it "reads files whose sizes add up to largest_total_bytesize" do
        TrustStore::LARGEST_DIRECTORY_TOTAL_BYTESIZE.should eq(16 * 1_048_576)
        with_directory do |directory|
          File.write(directory / "a.pem", padded_to(ROOT_PEMS[0], 3_000))
          File.write(directory / "b.pem", padded_to(ROOT_PEMS[1], 3_000))
          TrustStore.from_directory(directory, largest_total_bytesize: 6_000).size.should eq(2)
        end
      end
    end

    context "just past the boundary: limits below 1, one past each cap, and growing files" do
      it "refuses 0 and -1 for each limit, naming the limit" do
        with_directory do |directory|
          File.write(directory / "one.pem", "#")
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

      it "refuses 1,025 certificate files at the default limit and one past a lowered limit" do
        with_directory do |directory|
          File.write(directory / "0000.pem", ROOT_PEMS[0])
          (1..TrustStore::LARGEST_DIRECTORY_FILE_COUNT).each do |index|
            File.write(directory / "#{index.to_s.rjust(4, '0')}.crt", "")
          end
          expect_raises(Beryl::Certificates::Error, /holds more than 1024 certificate files/) do
            TrustStore.from_directory(directory)
          end
        end
        with_directory do |directory|
          File.write(directory / "a.pem", ROOT_PEMS[0])
          File.write(directory / "b.pem", ROOT_PEMS[1])
          File.symlink("a.pem", directory / "0a1b2c3d.0")
          expect_raises(Beryl::Certificates::Error, /holds more than 2 certificate files/) do
            TrustStore.from_directory(directory, largest_file_count: 2)
          end
        end
      end

      it "refuses a file one byte past the default, lowered, or raised file-size limit" do
        with_directory do |directory|
          File.write(directory / "root.pem", padded_to(ROOT_PEMS[0], TrustStore::LARGEST_DIRECTORY_FILE_BYTESIZE + 1))
          expect_raises(Beryl::Certificates::Error, /root\.pem has 1048577 bytes; the limit for a certificate file is 1048576/) do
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
          File.write(directory / "large.pem", padded_to(ROOT_PEMS[0], above_pem_default))
          expect_raises(Beryl::Certificates::Error, /large\.pem has 4194305 bytes; the limit for a certificate file is 4194304/) do
            TrustStore.from_directory(directory, largest_file_bytesize: Beryl::Encoding::PEM::LARGEST_TEXT_BYTESIZE)
          end
        end
      end

      it "refuses files whose sizes add up to one byte past largest_total_bytesize" do
        with_directory do |directory|
          File.write(directory / "a.pem", padded_to(ROOT_PEMS[0], 3_000))
          File.write(directory / "b.pem", padded_to(ROOT_PEMS[1], 3_000))
          expect_raises(Beryl::Certificates::Error, /pass 5999 bytes together/) do
            TrustStore.from_directory(directory, largest_total_bytesize: 5_999)
          end
        end
      end

      {% if flag?(:linux) %}
        it "catches a file whose size is not its length (/proc/self/maps) at the read-time cap" do
          with_directory do |directory|
            File.symlink("/proc/self/maps", directory / "maps.pem")
            File.info(directory / "maps.pem").size.should eq(0)
            expect_raises(Beryl::Certificates::Error, /maps\.pem grew past 100 bytes while it was read/) do
              TrustStore.from_directory(directory, largest_file_bytesize: 100)
            end
            # Under the limit it is read, and holds no certificate.
            TrustStore.from_directory(directory).size.should eq(0)
          end
        end
      {% else %}
        pending "catches a file whose size is not its length (/proc/self/maps) at the read-time cap (Linux only; CI runs it)"
      {% end %}
    end
  end
end
