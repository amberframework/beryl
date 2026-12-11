require "./certificate"

module Beryl::Certificates
  # The certificates a verifier trusts as the ends of paths (trust anchors).
  #
  # ```
  # Beryl::Certificates::TrustStore.mozilla                          # the pinned Mozilla root set
  # Beryl::Certificates::TrustStore.system                           # the operating system's bundle
  # Beryl::Certificates::TrustStore.from_pem(File.read("ca.pem"))    # an application's own CA
  # Beryl::Certificates::TrustStore.from_directory("/etc/ssl/certs") # an OpenSSL-style directory
  # ```
  #
  # `mozilla` is the Mozilla root set with the Websites trust bit, from the
  # CCADB report `IncludedRootsPEMTxt?TrustBitsInclude=Websites`, compiled
  # into Beryl and pinned by sha256 (`MOZILLA_ROOTS_SHA256`), so verdicts are
  # the same on every machine and change only with a Beryl release. Mozilla's
  # per-root "distrust for TLS after" dates are not applied.
  class TrustStore
    # The sha256 of `data/mozilla_root_certificates.pem`, checked by a spec.
    MOZILLA_ROOTS_SHA256 = "4d5d68b49a30f7a28efb573a9dce4fbe54a91dd99cf53419fbf783638e39b852"
    # When the root set was taken from the CCADB.
    MOZILLA_ROOTS_RETRIEVED = "2026-11-23"

    MOZILLA_ROOTS_PEM = {{ read_file("#{__DIR__}/data/mozilla_root_certificates.pem") }}

    # The bundles `system` reads, first one found wins: Debian and Ubuntu,
    # Fedora and RHEL, openSUSE, then Alpine and macOS (where the file
    # trails the keychain; see `system`).
    LIST_OF_SYSTEM_BUNDLE_PATHS = [
      "/etc/ssl/certs/ca-certificates.crt",
      "/etc/pki/tls/certs/ca-bundle.crt",
      "/etc/ssl/ca-bundle.pem",
      "/etc/ssl/cert.pem",
    ]

    getter list_of_certificates : Array(Certificate)
    @by_subject : Hash(Bytes, Array(Certificate))

    def initialize(list_of_certificates : Enumerable(Certificate))
      @list_of_certificates = list_of_certificates.to_a.uniq
      @by_subject = Hash(Bytes, Array(Certificate)).new
      @list_of_certificates.each do |certificate|
        (@by_subject[certificate.subject.encoded] ||= [] of Certificate) << certificate
      end
    end

    class_getter mozilla : TrustStore { from_pem(MOZILLA_ROOTS_PEM) }

    # The environment variable that names a PEM bundle to use in place of
    # the operating system's, as OpenSSL and Go read it.
    SYSTEM_BUNDLE_OVERRIDE_VARIABLE = "SSL_CERT_FILE"

    # The trust anchors in the operating system's bundle (see
    # `LIST_OF_SYSTEM_BUNDLE_PATHS`), or in the file `SSL_CERT_FILE` names
    # when it is set, as OpenSSL's default paths and Go's `crypto/x509`
    # honor it. Raises `Error` when no bundle is found.
    #
    # On macOS the keychain, not `/etc/ssl/cert.pem`, holds the roots the
    # system trusts, and the file falls behind it: on macOS 27.2.1 it lacks
    # SSL.com TLS ECC Root CA 2022 and AAA Certificate Services, so a
    # server whose chain ends there (www.example.com in November 2026) would
    # be refused. So on macOS, unless `SSL_CERT_FILE` is set, `system` is
    # that file joined with the pinned Mozilla set (`mozilla`).
    def self.system : TrustStore
      bundle = from_pem(File.read(system_bundle_path))
      return bundle unless joins_mozilla_roots_to_the_system_bundle?
      TrustStore.new(bundle.list_of_certificates + mozilla.list_of_certificates)
    end

    # Whether `system` adds the pinned Mozilla set to the bundle it reads:
    # on macOS when `SSL_CERT_FILE` is not set.
    def self.joins_mozilla_roots_to_the_system_bundle? : Bool
      {% if flag?(:darwin) %}
        ENV[SYSTEM_BUNDLE_OVERRIDE_VARIABLE]?.presence.nil?
      {% else %}
        false
      {% end %}
    end

    # The bundle `system` reads: the file `SSL_CERT_FILE` names when it is
    # set and not empty, else the first of `LIST_OF_SYSTEM_BUNDLE_PATHS`
    # that exists.
    def self.system_bundle_path : String
      if override = ENV[SYSTEM_BUNDLE_OVERRIDE_VARIABLE]?.presence
        raise Error.new("#{SYSTEM_BUNDLE_OVERRIDE_VARIABLE} names #{override}, which does not exist") unless File.exists?(override)
        return override
      end
      path = LIST_OF_SYSTEM_BUNDLE_PATHS.find { |candidate| File.exists?(candidate) }
      raise Error.new("no system certificate bundle found at #{LIST_OF_SYSTEM_BUNDLE_PATHS.join(", ")}") unless path
      path
    end

    # The certificates in the PEM *text*. A block that is not a certificate
    # Beryl can read is skipped (system bundles hold a few with old
    # encodings), and logged at debug level.
    def self.from_pem(text : String) : TrustStore
      list_of_certificates = [] of Certificate
      Encoding::PEM.decode(text, label: "CERTIFICATE").each do |der|
        list_of_certificates << Certificate.new(der)
      rescue error : MalformedCertificate
        Log.debug { "skipped a trust anchor that does not parse: #{error.message}" }
      end
      TrustStore.new(list_of_certificates)
    rescue error : Encoding::Error
      raise MalformedCertificate.new("the PEM text is malformed: #{error.message}")
    end

    # The most certificate files `from_directory` reads from one directory.
    # Debian's `/etc/ssl/certs` holds about 300 (a `*.pem` and a hashed link
    # per root) and Android's `/system/etc/security/cacerts` about 150.
    LARGEST_DIRECTORY_FILE_COUNT = 1_024
    # The largest certificate file `from_directory` reads, 1 MiB: a bundle
    # of every root, such as Debian's `ca-certificates.crt`, is about 250 KB.
    LARGEST_DIRECTORY_FILE_BYTESIZE = 1024 * 1024
    # The most bytes `from_directory` reads from one directory, 16 MiB.
    LARGEST_DIRECTORY_TOTAL_BYTESIZE = 16 * 1024 * 1024

    # The certificates in the directory at *path*, as OpenSSL's
    # `SSL_CERT_DIR` and `ca_certificates_path=` read one: the files named
    # `*.pem` or `*.crt`, and the hashed links (`5ad8a5d6.0`) that
    # `c_rehash` writes, in order of file name. Other files, such as a
    # README, are not opened.
    #
    # Each file is read as `from_pem` reads its text. When every file is
    # well-formed PEM, the store equals `from_pem` of the files joined in
    # that order; an anchor named by both a file and its hashed link is held
    # once. A file whose PEM is malformed (a bad block, a block never
    # closed) is skipped whole, the certificates before its bad block
    # included, as `from_pem` refuses the whole text. A link is followed
    # wherever it leads, as OpenSSL follows it: Debian's `/etc/ssl/certs`
    # is links into `/usr/share/ca-certificates`, and whoever can place a
    # link in the directory can as well place a certificate there.
    #
    # Each name is opened before it is examined, without waiting (so a FIFO
    # swapped in after the directory was listed cannot hang the reader),
    # and the type is taken from the open file. Logged at debug level and
    # skipped: a name that cannot be opened (a link that dangles or loops,
    # a file this process may not read), one that leads to something other
    # than a regular file (a directory, a device, a FIFO), and a file whose
    # PEM is malformed.
    #
    # Raises `Error` when a limit is below 1, when *path* is not a readable
    # directory, when it holds more than *largest_file_count* certificate
    # files, when one of them is larger than *largest_file_bytesize* (by
    # its size, or by what is read from it, for a file whose size is not
    # its length, such as one in `/proc`), or when together they pass
    # *largest_total_bytesize*.
    def self.from_directory(path : Path | String, *,
                            largest_file_count : Int32 = LARGEST_DIRECTORY_FILE_COUNT,
                            largest_file_bytesize : Int32 = LARGEST_DIRECTORY_FILE_BYTESIZE,
                            largest_total_bytesize : Int32 = LARGEST_DIRECTORY_TOTAL_BYTESIZE) : TrustStore
      {largest_file_count: largest_file_count, largest_file_bytesize: largest_file_bytesize,
       largest_total_bytesize: largest_total_bytesize}.each do |limit_name, limit|
        raise Error.new("#{limit_name} must be at least 1, not #{limit}") if limit < 1
      end
      directory = Path.new(path)
      list_of_names = list_of_certificate_file_names(directory, largest_file_count)
      list_of_certificates = [] of Certificate
      # Int64: the sum of many files of up to Int32::MAX bytes each.
      total_bytesize = 0_i64
      list_of_names.each do |name|
        text = read_certificate_file(directory / name, largest_file_bytesize)
        next unless text
        total_bytesize += text.bytesize
        if total_bytesize > largest_total_bytesize
          raise Error.new("the certificate files in #{directory} pass #{largest_total_bytesize} bytes together")
        end
        begin
          list_of_certificates.concat(certificates_from_pem(text, largest_file_bytesize))
        rescue error : MalformedCertificate
          Log.debug { "skipped #{directory / name}: #{error.message}" }
        end
      end
      TrustStore.new(list_of_certificates)
    end

    # The names in *directory* that `from_directory` reads, sorted. Stops
    # at the first name past *largest_file_count*, so a huge directory is
    # not listed whole.
    private def self.list_of_certificate_file_names(directory : Path, largest_file_count : Int32) : Array(String)
      list_of_names = [] of String
      begin
        Dir.each_child(directory) do |name|
          next unless certificate_file_name?(name)
          list_of_names << name
          if list_of_names.size > largest_file_count
            raise Error.new("#{directory} holds more than #{largest_file_count} certificate files")
          end
        end
      rescue error : File::Error
        raise Error.new("cannot read the certificate directory #{directory}: #{error.message}")
      end
      list_of_names.sort!
    end

    private def self.certificates_from_pem(text : String, largest_text_bytesize : Int32) : Array(Certificate)
      list_of_certificates = [] of Certificate
      Encoding::PEM.decode_blocks(text, largest_text_bytesize: largest_text_bytesize).each do |block|
        next unless block.label == "CERTIFICATE"
        begin
          list_of_certificates << Certificate.new(block.bytes)
        rescue error : MalformedCertificate
          Log.debug { "skipped a trust anchor that does not parse: #{error.message}" }
        end
      end
      list_of_certificates
    rescue error : Encoding::Error
      raise MalformedCertificate.new("the PEM text is malformed: #{error.message}")
    end

    private def self.certificate_file_name?(name : String) : Bool
      name.ends_with?(".pem") || name.ends_with?(".crt") || hashed_certificate_name?(name)
    end

    # Whether *name* is a hashed link `c_rehash` and `openssl rehash` write:
    # eight lowercase hex digits of the subject hash, a dot, and one or more
    # decimal digits (`*.r0` names are CRLs and are not read). Checked on raw
    # bytes so `Beryl::Certificates` stays free of `Regex` and PCRE2.
    private def self.hashed_certificate_name?(name : String) : Bool
      return false if name.bytesize < 10
      bytes = name.to_slice
      return false unless bytes[8] == '.'.ord
      8.times do |index|
        byte = bytes[index]
        is_hex = (byte >= '0'.ord && byte <= '9'.ord) || (byte >= 'a'.ord && byte <= 'f'.ord)
        return false unless is_hex
      end
      (9...bytes.size).each do |index|
        byte = bytes[index]
        return false unless byte >= '0'.ord && byte <= '9'.ord
      end
      true
    end

    # The text of the file at *path*, following links, or nil (logged) when
    # it cannot be opened or is not a regular file. Raises `Error` when it
    # is larger than *largest_file_bytesize*: by the size the open file
    # reports, and again by reading at most one byte past the limit, for a
    # file that grows or whose size is not its length.
    private def self.read_certificate_file(path : Path, largest_file_bytesize : Int32) : String?
      file = open_without_waiting(path)
      return nil unless file
      begin
        file_status = file.info
        unless file_status.file?
          Log.debug { "skipped #{path}: it is a #{file_status.type.to_s.downcase}, not a regular file" }
          return nil
        end
        if file_status.size > largest_file_bytesize
          raise Error.new("#{path} has #{file_status.size} bytes; the limit for a certificate file is #{largest_file_bytesize}")
        end
        text = IO::Sized.new(file, read_size: largest_file_bytesize.to_u64 + 1).gets_to_end
        if text.bytesize > largest_file_bytesize
          raise Error.new("#{path} grew past #{largest_file_bytesize} bytes while it was read")
        end
        text
      rescue error : IO::Error
        raise Error.new("cannot read the certificate file #{path}: #{error.message}")
      ensure
        file.close
      end
    end

    # Opens *path* for reading, following links, or returns nil (logged)
    # when it cannot be opened. On Unix the open does not wait
    # (`O_NONBLOCK`), so a FIFO with no writer cannot hang it; a regular
    # file reads the same either way.
    private def self.open_without_waiting(path : Path) : IO::FileDescriptor?
      {% if flag?(:unix) %}
        descriptor = LibC.open(path.to_s.check_no_null_byte, LibC::O_RDONLY | LibC::O_NONBLOCK | LibC::O_CLOEXEC)
        if descriptor < 0
          error_message = Errno.value.message
          Log.debug { "skipped #{path}: #{error_message}" }
          return nil
        end
        IO::FileDescriptor.new(descriptor)
      {% else %}
        begin
          File.new(path)
        rescue error : File::Error
          Log.debug { "skipped #{path}: #{error.message}" }
          nil
        end
      {% end %}
    end

    # The anchors whose subject is *name*.
    def list_of_anchors_named(name : DistinguishedName) : Array(Certificate)
      @by_subject[name.encoded]? || [] of Certificate
    end

    def includes?(certificate : Certificate) : Bool
      list_of_anchors_named(certificate.subject).includes?(certificate)
    end

    def size : Int32
      @list_of_certificates.size
    end
  end
end
