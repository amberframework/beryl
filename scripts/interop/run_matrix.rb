#!/usr/bin/ruby
# frozen_string_literal: true

# Runs Beryl's TLS 1.3 interop matrix: the example server against OpenSSL
# s_client, curl and Go's crypto/tls, and the example client against
# OpenSSL s_server and Go, over every suite, both groups, HelloRetryRequest,
# ALPN, resumption, KeyUpdate and the three key types; OpenSSL s_client
# and the Go client presenting client certificates to the example server
# in required mode, which answers with the client's subject; and the
# example client presenting a certificate of each key type to s_server
# -Verify 1 and to Go's tls.RequireAndVerifyClientCert; and the hybrid
# group X25519MLKEM768 with OpenSSL, curl and Go both ways, including the
# fallbacks to X25519 with and without a HelloRetryRequest.
#
#   /usr/bin/ruby scripts/interop/install_tools.rb TOOLS
#   /usr/bin/ruby scripts/interop/run_matrix.rb TOOLS [--crystal crystal-alpha] [--report matrix.md]
#       [--chrome PATH] [--cloudflare]
#
# --chrome adds a cell where that Google Chrome, strictly headless with a
# throwaway profile, loads a page from the example server, trusting only
# its leaf's key (--ignore-certificate-errors-spki-list); the cell passes
# when the server logs X25519MLKEM768 for Chrome's request, after which
# Chrome and its helpers are killed.
# --cloudflare adds cells where the example client fetches Cloudflare's
# /cdn-cgi/trace pages over the internet; each passes when the client
# negotiated X25519MLKEM768 and the page reports kex=X25519MLKEM768.
# Both are off by default, so CI runs only the loopback cells.
#
# TOOLS is the prefix install_tools.rb filled (OpenSSL 4.1.0, curl 8.23.0
# built against it, Go 1.27.4, each checked by sha256). Certificates and
# keys are made fresh in a scratch folder by that OpenSSL, so none is kept
# in the repository. Each cell prints `ok` or `FAILED` with the line it
# looked for; the run exits 1 when any cell fails.

require "base64"
require "digest"
require "fileutils"
require "open3"
require "optparse"
require "socket"
require "timeout"
require "tmpdir"
require_relative "chrome_cleanup"
require_relative "test_certificates"

REPOSITORY_ROOT = File.expand_path("../..", __dir__)

options = { crystal: "crystal-alpha", report: nil, chrome: nil, cloudflare: false }
OptionParser.new do |parser|
  parser.banner = "usage: run_matrix.rb TOOLS [options]"
  parser.on("--crystal COMMAND", "Crystal compiler (crystal-alpha)") { |value| options[:crystal] = value }
  parser.on("--report PATH", "Write the matrix as Markdown to PATH") { |value| options[:report] = value }
  parser.on("--chrome PATH", "Add the headless Google Chrome cell, run with the Chrome at PATH") { |value| options[:chrome] = value }
  parser.on("--cloudflare", "Add the cells that fetch Cloudflare's trace pages over the internet") { options[:cloudflare] = true }
end.parse!

# The User-Agent of every request the matrix sends off this machine.
OUTBOUND_USER_AGENT = "AgentC-Consulting-research/1.0 (+https://agentc.consulting; agent_c@agentc.consulting)"
tools = File.expand_path(ARGV[0] || abort("usage: run_matrix.rb TOOLS [options]"))

OPENSSL = File.join(tools, "openssl", "bin", "openssl")
CURL = File.join(tools, "curl", "bin", "curl")
GO = File.join(tools, "go", "bin", "go")
TOOL_ENVIRONMENT = {
  "LD_LIBRARY_PATH" => File.join(tools, "openssl", "lib"),
  "DYLD_LIBRARY_PATH" => File.join(tools, "openssl", "lib"),
}.freeze

def run_checked(environment, *command, chdir: Dir.pwd)
  output, status = Open3.capture2e(environment, *command, chdir: chdir)
  raise "failed (#{status.exitstatus}): #{command.join(" ")}\n#{output}" unless status.success?

  output
end

def free_port
  server = TCPServer.new("127.0.0.1", 0)
  port = server.addr[1]
  server.close
  port
end

# Starts a server process and waits until *ready* appears in its output or
# the port accepts connections. Returns the pid, the port and the output
# reader.
def start_server(command, port: nil, ready: nil)
  reader, writer = IO.pipe
  pid = Process.spawn(TOOL_ENVIRONMENT, *command, out: writer, err: writer, pgroup: true)
  writer.close
  output = +""
  Timeout.timeout(20) do
    loop do
      if ready
        line = reader.gets or raise "the server exited: #{output}"
        output << line
        if (match = line.match(ready))
          port ||= match[1].to_i
          break
        end
      else
        begin
          TCPSocket.new("127.0.0.1", port).close
          break
        rescue Errno::ECONNREFUSED
          sleep 0.05
        end
      end
    end
  end
  [pid, port, reader]
end

def stop_server(pid)
  Process.kill("TERM", -pid)
rescue Errno::ESRCH
ensure
  begin
    Process.wait(pid)
  rescue Errno::ECHILD
  end
end

# Runs a client to its end. *stdin_data* is a string, or a list of strings
# written one second apart and followed by two seconds of open input, for an
# interactive s_client that reads its commands only after the handshake.
def client_output(command, stdin_data: "")
  Timeout.timeout(30) do
    Open3.popen2e(TOOL_ENVIRONMENT, *command) do |stdin, output, _|
      reader = Thread.new { output.read }
      if stdin_data.is_a?(Array)
        stdin_data.each do |piece|
          sleep 1
          stdin.write(piece)
          stdin.flush
        end
        sleep 2
      else
        stdin.write(stdin_data)
      end
      stdin.close
      reader.value
    end
  end
rescue Timeout::Error
  "TIMEOUT"
end

# Runs a browser in its own process group until the server's output on
# *server_reader* has a line matching *served*, or 90 seconds pass, then
# kills the browser with all of its helper processes. A headless browser
# keeps its connection open after the page, so the server's log of the
# request, not the browser's exit, ends the cell. Returns the server's
# lines read meanwhile.
def browser_served_output(command, server_reader, served)
  pid = Process.spawn(*command, out: File::NULL, err: File::NULL, pgroup: true)
  output = +""
  begin
    Timeout.timeout(90) do
      loop do
        line = server_reader.gets or break
        output << line
        break if line.match?(served)
      end
    end
  rescue Timeout::Error
    output << "TIMEOUT\n"
  ensure
    begin
      Process.kill("KILL", -pid)
    rescue Errno::ESRCH
    end
    begin
      Process.wait(pid)
    rescue Errno::ECHILD
    end
  end
  output
end

Dir.mktmpdir("beryl-interop") do |work|
  # Certificates: one root, a leaf per key type for localhost and 127.0.0.1,
  # and client certificates from the same root (one P-256 for the example
  # server's cells, one per key type for the example client's).
  TestCertificates.generate(OPENSSL, TOOL_ENVIRONMENT, work)
  TestCertificates.generate_client(OPENSSL, TOOL_ENVIRONMENT, work)
  TestCertificates::LIST_OF_KEY_KINDS.each_key { |kind| TestCertificates.generate_client(OPENSSL, TOOL_ENVIRONMENT, work, kind: kind) }
  TestCertificates.generate_post_quantum(OPENSSL, TOOL_ENVIRONMENT, work)

  # The Beryl examples, linked without OpenSSL, and the Go peer.
  %w(https_server https_client).each do |name|
    run_checked({}, options[:crystal], "build", "-Dwithout_openssl", File.join(REPOSITORY_ROOT, "examples", "#{name}.cr"),
                "-o", File.join(work, name), chdir: REPOSITORY_ROOT)
  end
  go_environment = { "GOTOOLCHAIN" => "local", "GOFLAGS" => "-mod=mod -modcacherw", "CGO_ENABLED" => "0",
                     "GOPATH" => File.join(work, "gopath"), "GOCACHE" => File.join(work, "gocache") }
  run_checked(go_environment, GO, "build", "-o", File.join(work, "go_peer"), ".", chdir: File.join(__dir__, "go_peer"))

  beryl_server = File.join(work, "https_server")
  beryl_client = File.join(work, "https_client")
  go_peer = File.join(work, "go_peer")
  ca = File.join(work, "ca.pem")
  chain = ->(kind) { File.join(work, "#{kind}-chain.pem") }
  key = ->(kind) { File.join(work, "#{kind}.key") }
  suites = %w(TLS_AES_128_GCM_SHA256 TLS_CHACHA20_POLY1305_SHA256 TLS_AES_256_GCM_SHA384)

  results = []
  record = lambda do |peer, case_name, output, list_of_expected|
    missing = list_of_expected.reject { |pattern| output.match?(pattern) }
    results << { peer: peer, case_name: case_name, ok: missing.empty?, missing: missing.map(&:source) }
    status = missing.empty? ? "ok" : "FAILED (looked for #{missing.map(&:source).join(", ")})"
    puts format("%-34s %-46s %s", peer, case_name, status)
    next if missing.empty?

    # A tool prints its errors and alerts to stderr, ahead of the buffered
    # report, so they are shown even when they fall outside the tail.
    list_of_lines = output.lines
    tail = list_of_lines.last(15)
    list_of_errors = (list_of_lines - tail).select { |line| line.match?(/error|alert/i) }
    puts (list_of_errors + tail).map { |line| "    | #{line}" }.join
  end

  # Runs a cell against the Beryl example server. Its output is read as it
  # comes, so the pipe never fills, and is shown after any cell that failed
  # against it.
  with_beryl_server = lambda do |kind, extra, &block|
    pid, port, reader = start_server([beryl_server, "--port", "0", "--certificate-chain", chain.(kind), "--private-key", key.(kind), *extra],
                                     ready: %r{listening on https://127\.0\.0\.1:(\d+)})
    server_output = Thread.new { reader.read.to_s }
    recorded_count = results.size
    begin
      block.call(port)
    ensure
      stop_server(pid)
      output = server_output.value
      if results.drop(recorded_count).any? { |result| !result[:ok] }
        puts "    the Beryl server's output:"
        puts output.lines.last(30).map { |line| "    | #{line}" }.join
      end
    end
  end

  # Beryl server, OpenSSL s_client.
  s_client = ->(port, *arguments) { [OPENSSL, "s_client", "-connect", "127.0.0.1:#{port}", "-servername", "localhost", "-CAfile", ca, "-verify_return_error", *arguments] }
  get = "GET / HTTP/1.0\r\nHost: localhost\r\n\r\n"
  suites.each do |suite|
    with_beryl_server.call("p256", []) do |port|
      output = client_output(s_client.(port, "-ciphersuites", suite, "-ign_eof"), stdin_data: get)
      record.call("openssl s_client -> Beryl server", "#{suite}, P-256 certificate", output, [/Ciphersuite: #{suite}|Cipher is #{suite}/, /hello from beryl/])
    end
  end
  { "rsa" => /rsa_pss_rsae_sha256|RSA-PSS/, "ed25519" => /ed25519|Ed25519/ }.each do |kind, signature|
    with_beryl_server.call(kind, []) do |port|
      output = client_output(s_client.(port, "-ign_eof"), stdin_data: get)
      record.call("openssl s_client -> Beryl server", "#{kind} certificate", output, [signature, /hello from beryl/])
    end
  end
  with_beryl_server.call("p256", []) do |port|
    output = client_output(s_client.(port, "-groups", "P-256", "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "secp256r1 key share", output, [/P-256|prime256v1|secp256r1/, /hello from beryl/])
  end
  with_beryl_server.call("p256", ["--groups", "Secp256r1"]) do |port|
    output = client_output(s_client.(port, "-groups", "X25519:P-256", "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "HelloRetryRequest to secp256r1", output, [/P-256|prime256v1|secp256r1/, /hello from beryl/])
  end
  with_beryl_server.call("p256", ["--alpn", "h2,http/1.1"]) do |port|
    output = client_output(s_client.(port, "-alpn", "http/1.1", "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "ALPN http/1.1", output, [%r{ALPN protocol: http/1\.1}, /hello from beryl/])
  end
  with_beryl_server.call("p256", []) do |port|
    session = File.join(work, "session.pem")
    client_output(s_client.(port, "-sess_out", session, "-ign_eof"), stdin_data: get)
    output = client_output(s_client.(port, "-sess_in", session, "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "resumption with a ticket", output, [/Reused, TLSv1\.3/, /hello from beryl/])
  end
  with_beryl_server.call("p256", []) do |port|
    # Interactive commands work only without -ign_eof and -quiet.
    output = client_output(s_client.(port, "-msg"), stdin_data: ["K\n", get])
    record.call("openssl s_client -> Beryl server", "KeyUpdate (update requested)", output,
                [/>>> TLS 1\.3, Handshake \[length 0005\], KeyUpdate/, /<<< TLS 1\.3, Handshake \[length 0005\], KeyUpdate/, /hello from beryl/])
  end

  # Beryl server, curl.
  curl = ->(port, *arguments) { [CURL, "-sS", "-v", "--cacert", ca, "--tlsv1.3", *arguments, "https://localhost:#{port}/"] }
  suites.each do |suite|
    with_beryl_server.call("p256", []) do |port|
      output = client_output(curl.(port, "--tls13-ciphers", suite))
      record.call("curl -> Beryl server", suite, output, [/#{suite}/, /hello from beryl/])
    end
  end
  { "X25519" => /X25519|x25519/, "P-256" => /P-256|prime256v1|secp256r1/ }.each do |group, pattern|
    with_beryl_server.call("rsa", []) do |port|
      output = client_output(curl.(port, "--curves", group))
      record.call("curl -> Beryl server", "#{group}, RSA certificate", output, [pattern, /hello from beryl/])
    end
  end
  with_beryl_server.call("ed25519", ["--alpn", "http/1.1"]) do |port|
    output = client_output(curl.(port, "--http1.1"))
    record.call("curl -> Beryl server", "ALPN http/1.1, Ed25519 certificate", output, [%r{ALPN: server accepted http/1\.1}, /hello from beryl/])
  end

  # Beryl server, Go client.
  go_client = ->(port, *arguments) { [go_peer, "client", "-addr", "127.0.0.1:#{port}", "-servername", "localhost", "-ca", ca, *arguments] }
  %w(p256 rsa ed25519).each do |kind|
    with_beryl_server.call(kind, []) do |port|
      output = client_output(go_client.(port))
      record.call("Go client -> Beryl server", "#{kind} certificate, Go's default groups", output, [/negotiated: TLS_AES_128_GCM_SHA256 X25519MLKEM768 /, /body=hello from beryl/])
    end
  end
  with_beryl_server.call("p256", ["--groups", "Secp256r1"]) do |port|
    output = client_output(go_client.(port))
    record.call("Go client -> Beryl server", "HelloRetryRequest to secp256r1", output, [/CurveP256/, /body=hello from beryl/])
  end
  with_beryl_server.call("p256", ["--cipher-suites", "TLS_CHACHA20_POLY1305_SHA256,TLS_AES_256_GCM_SHA384"]) do |port|
    output = client_output(go_client.(port, "-groups", "P256"))
    record.call("Go client -> Beryl server", "ChaCha20-Poly1305 chosen by Beryl, P-256", output, [/TLS_CHACHA20_POLY1305_SHA256 CurveP256/, /body=hello from beryl/])
  end
  with_beryl_server.call("p256", ["--alpn", "http/1.1"]) do |port|
    output = client_output(go_client.(port, "-alpn", "http/1.1", "-connections", "2"))
    record.call("Go client -> Beryl server", "ALPN and resumption", output, [%r{alpn=http/1\.1 resumed=false}, %r{alpn=http/1\.1 resumed=true}])
  end

  # Beryl server requiring a client certificate: OpenSSL s_client and the
  # Go client present one from the interop root, and Beryl answers with its
  # subject.
  client_subject = /client=#{Regexp.escape(TestCertificates::CLIENT_SUBJECT)}/
  requiring_client_certificates = ["--client-verify", "required", "--client-ca", ca]
  with_beryl_server.call("p256", requiring_client_certificates) do |port|
    output = client_output(s_client.(port, "-cert", File.join(work, "client.pem"), "-key", key.("client"), "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "client certificate, required", output, [/hello from beryl/, client_subject])
  end
  with_beryl_server.call("p256", requiring_client_certificates) do |port|
    output = client_output(s_client.(port, "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "no client certificate, required (certificate_required)", output,
                [/certificate required/])
  end
  with_beryl_server.call("rsa", requiring_client_certificates) do |port|
    output = client_output(go_client.(port, "-cert", chain.("client"), "-key", key.("client"), "-connections", "2"))
    record.call("Go client -> Beryl server", "client certificate, required, then resumed", output,
                [/resumed=false body=hello from beryl\s+#{client_subject.source}/, /resumed=true body=hello from beryl\s+#{client_subject.source}/])
  end

  # Beryl client, OpenSSL s_server.
  with_s_server = lambda do |kind, extra, &block|
    port = free_port
    pid, = start_server([OPENSSL, "s_server", "-accept", port.to_s, "-cert", File.join(work, "#{kind}.pem"),
                         "-cert_chain", ca, "-key", key.(kind), "-tls1_3", "-www", *extra], port: port)
    begin
      block.call(port)
    ensure
      stop_server(pid)
    end
  end
  beryl = ->(port, *arguments) { [beryl_client, "--host", "localhost", "--connect", "127.0.0.1", "--port", port.to_s, "--ca-certificates", ca, *arguments] }
  suites.each do |suite|
    with_s_server.call("p256", ["-ciphersuites", suite]) do |port|
      output = client_output(beryl.(port))
      record.call("Beryl client -> openssl s_server", suite, output, [/negotiated: TLSv1\.3 #{suite} X25519/])
    end
  end
  %w(rsa ed25519).each do |kind|
    with_s_server.call(kind, []) do |port|
      output = client_output(beryl.(port))
      record.call("Beryl client -> openssl s_server", "#{kind} certificate", output, [/negotiated: TLSv1\.3/])
    end
  end
  with_s_server.call("p256", ["-groups", "P-256"]) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> openssl s_server", "HelloRetryRequest to secp256r1", output, [/negotiated: TLSv1\.3 \S+ Secp256r1/])
  end
  with_s_server.call("p256", ["-alpn", "http/1.1"]) do |port|
    output = client_output(beryl.(port, "--alpn", "h2,http/1.1"))
    record.call("Beryl client -> openssl s_server", "ALPN http/1.1", output, [%r{alpn=http/1\.1}])
  end
  with_s_server.call("p256", []) do |port|
    output = client_output(beryl.(port, "--connections", "2"))
    record.call("Beryl client -> openssl s_server", "resumption with a ticket", output, [/resumed=false/, /resumed=true/])
  end
  with_s_server.call("p256", []) do |port|
    output = client_output(beryl.(port, "--key-update"))
    record.call("Beryl client -> openssl s_server", "KeyUpdate (update requested)", output, [/negotiated: TLSv1\.3/])
  end

  # Beryl client presenting a certificate of each key type to s_server,
  # which requires one and verifies it to the root (-Verify 1); its verify
  # callback prints the verified subject, and its -www page the result.
  client_certificate = ->(kind) { ["--certificate-chain", chain.("client-#{kind}"), "--private-key", key.("client-#{kind}")] }
  %w(p256 rsa ed25519).each do |kind|
    port = free_port
    pid, _, server_output = start_server([OPENSSL, "s_server", "-accept", port.to_s, "-cert", File.join(work, "p256.pem"),
                                          "-cert_chain", ca, "-key", key.("p256"), "-tls1_3", "-www", "-Verify", "1", "-CAfile", ca],
                                         port: port)
    begin
      output = client_output(beryl.(port, *client_certificate.(kind)))
    ensure
      stop_server(pid)
    end
    output += server_output.read
    record.call("Beryl client -> openssl s_server -Verify 1", "client certificate, #{kind}", output,
                [/negotiated: TLSv1\.3/, /depth=0 CN\s?=\s?#{TestCertificates::CLIENT_SUBJECT.sub("CN=", "")} #{kind}\nverify return:1/, /Verify return code: 0 \(ok\)/])
  end

  # Beryl client, Go server.
  with_go_server = lambda do |kind, extra, &block|
    pid, port, = start_server([go_peer, "server", "-addr", "127.0.0.1:0", "-cert", chain.(kind), "-key", key.(kind), *extra],
                              ready: /listening on 127\.0\.0\.1:(\d+)/)
    begin
      block.call(port)
    ensure
      stop_server(pid)
    end
  end
  %w(p256 rsa ed25519).each do |kind|
    with_go_server.call(kind, []) do |port|
      output = client_output(beryl.(port))
      record.call("Beryl client -> Go server", "#{kind} certificate", output, [/hello from go/, /negotiated: TLSv1\.3/])
    end
  end
  with_go_server.call("p256", ["-groups", "P256"]) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> Go server", "HelloRetryRequest to secp256r1", output, [/hello from go/, /Secp256r1/])
  end
  suites.each do |suite|
    with_go_server.call("p256", []) do |port|
      output = client_output(beryl.(port, "--cipher-suites", suite))
      record.call("Beryl client -> Go server", suite, output, [/hello from go/, /negotiated: TLSv1\.3 #{suite}/])
    end
  end
  with_go_server.call("p256", ["-alpn", "http/1.1"]) do |port|
    output = client_output(beryl.(port, "--alpn", "http/1.1", "--connections", "2", "--key-update"))
    record.call("Beryl client -> Go server", "ALPN, resumption and KeyUpdate", output, [%r{alpn=http/1\.1 resumed=false}, %r{alpn=http/1\.1 resumed=true}])
  end

  # Beryl client presenting a certificate of each key type to a Go server
  # with tls.RequireAndVerifyClientCert, which answers with the verified
  # subject.
  %w(p256 rsa ed25519).each do |kind|
    with_go_server.call("p256", ["-client-ca", ca]) do |port|
      output = client_output(beryl.(port, *client_certificate.(kind)))
      record.call("Beryl client -> Go server (RequireAndVerifyClientCert)", "client certificate, #{kind}", output,
                  [/negotiated: TLSv1\.3/, /verified client: #{Regexp.escape(TestCertificates::CLIENT_SUBJECT)} #{kind}/])
    end
  end

  # X25519MLKEM768 (draft-ietf-tls-ecdhe-mlkem), Beryl's first group. The
  # example server prints "tls: ADDRESS VERSION SUITE GROUP
  # cnsa_2_profile=met|missed" per request, and the cells read the group
  # from both ends where the tool prints it.
  hybrid = /X25519MLKEM768/
  with_beryl_server_log = lambda do |extra, kind = "p256", &block|
    pid, port, reader = start_server([beryl_server, "--port", "0", "--certificate-chain", chain.(kind), "--private-key", key.(kind), *extra],
                                     ready: %r{listening on https://127\.0\.0\.1:(\d+)})
    begin
      output = block.call(port)
    ensure
      stop_server(pid)
    end
    output + reader.read.to_s
  end
  output = with_beryl_server_log.call([]) { |port| client_output(s_client.(port, "-groups", "X25519MLKEM768", "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "X25519MLKEM768 (-groups X25519MLKEM768)", output,
              [/Negotiated TLS1\.3 group: X25519MLKEM768/, /tls: \S+ TLSv1\.3 \S+ X25519MLKEM768/, /hello from beryl/])
  output = with_beryl_server_log.call([]) { |port| client_output(s_client.(port, "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "X25519MLKEM768 with OpenSSL's default groups", output,
              [/Negotiated TLS1\.3 group: X25519MLKEM768/, /tls: \S+ TLSv1\.3 \S+ X25519MLKEM768/, /hello from beryl/])
  # OpenSSL sends a share for its first group only; Beryl asks for the
  # hybrid with a HelloRetryRequest, which -msg shows as a second
  # ClientHello.
  output = with_beryl_server_log.call([]) { |port| client_output(s_client.(port, "-groups", "X25519:X25519MLKEM768", "-msg", "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "HelloRetryRequest to X25519MLKEM768", output,
              [/ClientHello.*ClientHello/m, /Negotiated TLS1\.3 group: X25519MLKEM768/, /tls: \S+ TLSv1\.3 \S+ X25519MLKEM768/, /hello from beryl/])
  # Here OpenSSL sends only the hybrid share, and a server without the
  # hybrid asks for X25519 (OpenSSL names a classical group as its "Peer
  # Temp Key").
  output = with_beryl_server_log.call(["--groups", "X25519,Secp256r1"]) { |port| client_output(s_client.(port, "-groups", "X25519MLKEM768:X25519", "-msg", "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "HelloRetryRequest to X25519 when the server leaves out X25519MLKEM768", output,
              [/ClientHello.*ClientHello/m, /Peer Temp Key: X25519,/, /tls: \S+ TLSv1\.3 \S+ X25519 cnsa_2_profile=missed\n/, /hello from beryl/])
  output = with_beryl_server_log.call([]) { |port| client_output(curl.(port, "--curves", "X25519MLKEM768")) }
  record.call("curl -> Beryl server", "X25519MLKEM768", output, [%r{TLSv1\.3 / \S+ / X25519MLKEM768}, /tls: \S+ TLSv1\.3 \S+ X25519MLKEM768/, /hello from beryl/])
  output = with_beryl_server_log.call([]) { |port| client_output(go_client.(port, "-groups", "X25519MLKEM768")) }
  record.call("Go client -> Beryl server", "X25519MLKEM768 only", output, [/negotiated: \S+ X25519MLKEM768 /, /tls: \S+ TLSv1\.3 \S+ X25519MLKEM768/, /body=hello from beryl/])
  output = with_beryl_server_log.call(["--groups", "X25519"]) { |port| client_output(go_client.(port)) }
  record.call("Go client -> Beryl server", "X25519 when the server leaves out X25519MLKEM768", output, [/negotiated: \S+ X25519 /, /body=hello from beryl/])

  # MLKEM1024 (0x0202, draft-ietf-tls-mlkem), the one group of the CNSA 2.0
  # profile for TLS. Beryl supports it and offers it only when a context
  # lists it, so every cell names it on both ends, with
  # TLS_AES_256_GCM_SHA384 as that profile requires.
  pure = ["--groups", "MLKEM1024"]
  output = with_beryl_server_log.call(pure) { |port| client_output(s_client.(port, "-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "MLKEM1024 with TLS_AES_256_GCM_SHA384", output,
              [/Negotiated TLS1\.3 group: MLKEM1024/, /tls: \S+ TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024/, /hello from beryl/])
  # OpenSSL sends a share for X25519 only; Beryl asks for MLKEM1024 with a
  # HelloRetryRequest because its first group is post-quantum.
  output = with_beryl_server_log.call(["--groups", "MLKEM1024,X25519"]) { |port| client_output(s_client.(port, "-groups", "X25519:MLKEM1024", "-msg", "-ign_eof"), stdin_data: get) }
  record.call("openssl s_client -> Beryl server", "HelloRetryRequest to MLKEM1024", output,
              [/ClientHello.*ClientHello/m, /Negotiated TLS1\.3 group: MLKEM1024/, /tls: \S+ TLSv1\.3 \S+ MLKEM1024/, /hello from beryl/])
  output = with_beryl_server_log.call(pure) { |port| client_output(curl.(port, "--curves", "MLKEM1024")) }
  record.call("curl -> Beryl server", "MLKEM1024", output, [%r{TLSv1\.3 / \S+ / MLKEM1024}, /tls: \S+ TLSv1\.3 \S+ MLKEM1024/, /hello from beryl/])
  with_s_server.call("p256", ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384"]) do |port|
    output = client_output(beryl.(port, *pure))
    record.call("Beryl client -> openssl s_server", "MLKEM1024 with TLS_AES_256_GCM_SHA384", output, [/negotiated: TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024 /])
  end
  with_s_server.call("p256", ["-groups", "MLKEM1024"]) do |port|
    output = client_output(beryl.(port, "--groups", "X25519,MLKEM1024"))
    record.call("Beryl client -> openssl s_server", "X25519 share only, HelloRetryRequest to MLKEM1024", output, [/negotiated: TLSv1\.3 \S+ MLKEM1024 /])
  end

  beryl_hybrid_only = ["--groups", "X25519MLKEM768,X25519"]
  with_s_server.call("p256", ["-groups", "X25519MLKEM768"]) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> openssl s_server", "X25519MLKEM768 (-groups X25519MLKEM768)", output, [/negotiated: TLSv1\.3 \S+ X25519MLKEM768 /])
  end
  with_s_server.call("p256", []) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> openssl s_server", "X25519MLKEM768 with OpenSSL's default groups", output, [/negotiated: TLSv1\.3 \S+ X25519MLKEM768 /])
  end
  with_s_server.call("p256", ["-groups", "x25519"]) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> openssl s_server", "X25519 from the second share (s_server -groups x25519)", output, [/negotiated: TLSv1\.3 \S+ X25519 /])
  end
  with_s_server.call("p256", ["-groups", "x25519"]) do |port|
    output = client_output(beryl.(port, *beryl_hybrid_only))
    record.call("Beryl client -> openssl s_server", "hybrid share only, HelloRetryRequest to X25519", output, [/negotiated: TLSv1\.3 \S+ X25519 /])
  end
  with_go_server.call("p256", []) do |port|
    output = client_output(beryl.(port))
    record.call("Beryl client -> Go server", "X25519MLKEM768 with Go's default groups", output, [/hello from go/, /negotiated: TLSv1\.3 \S+ X25519MLKEM768 /])
  end
  with_go_server.call("p256", ["-groups", "X25519MLKEM768"]) do |port|
    output = client_output(beryl.(port, *beryl_hybrid_only))
    record.call("Beryl client -> Go server", "X25519MLKEM768 only", output, [/hello from go/, /negotiated: TLSv1\.3 \S+ X25519MLKEM768 /])
  end
  with_go_server.call("p256", ["-groups", "X25519"]) do |port|
    output = client_output(beryl.(port, *beryl_hybrid_only))
    record.call("Beryl client -> Go server", "hybrid share only, HelloRetryRequest to X25519", output, [/hello from go/, /negotiated: TLSv1\.3 \S+ X25519 /])
  end

  # ML-DSA (FIPS 204) in certificates (RFC 9881) and in CertificateVerify
  # (mldsa44 0x0904, mldsa65 0x0905, mldsa87 0x0906, draft-ietf-tls-mldsa),
  # against OpenSSL in both roles. The leaves and their ML-DSA-87 root are
  # OpenSSL's, so each cell also checks that Beryl reads OpenSSL's
  # certificates and private key files, and that OpenSSL accepts Beryl's
  # signatures. ML-DSA is opt-in on a Beryl client: it lists the schemes.
  pq_ca = File.join(work, "pq-ca.pem")
  pq_s_client = ->(port, *arguments) { [OPENSSL, "s_client", "-connect", "127.0.0.1:#{port}", "-servername", "localhost", "-CAfile", pq_ca, "-verify_return_error", *arguments] }
  pq_beryl = ->(port, *arguments) { [beryl_client, "--host", "localhost", "--connect", "127.0.0.1", "--port", port.to_s, "--ca-certificates", pq_ca, *arguments] }
  pq_s_server = lambda do |kind, extra, &block|
    port = free_port
    pid, _, server_output = start_server([OPENSSL, "s_server", "-accept", port.to_s, "-cert", File.join(work, "#{kind}.pem"),
                                          "-cert_chain", pq_ca, "-key", key.(kind), "-tls1_3", "-www", *extra], port: port)
    begin
      output = block.call(port)
    ensure
      stop_server(pid)
    end
    output + server_output.read.to_s
  end
  beryl_scheme = { "mldsa44" => "MlDsa44", "mldsa65" => "MlDsa65", "mldsa87" => "MlDsa87" }
  TestCertificates::LIST_OF_POST_QUANTUM_KEY_KINDS.each_key do |kind|
    with_beryl_server.call(kind, []) do |port|
      output = client_output(pq_s_client.(port, "-sigalgs", [kind, "mldsa87"].uniq.join(":"), "-ign_eof"), stdin_data: get)
      record.call("openssl s_client -> Beryl server", "#{kind} certificate and CertificateVerify", output,
                  [/Peer signature type: #{kind}/, /Verify return code: 0 \(ok\)/, /hello from beryl/])
    end
    # The leaf's own scheme for CertificateVerify, and mldsa87 for the
    # root's signature on the leaf: s_server sends a chain only when the
    # client's signature_algorithms_cert covers every signature in it.
    output = pq_s_server.call(kind, []) do |port|
      client_output(pq_beryl.(port, "--signature-schemes", [beryl_scheme.fetch(kind), "MlDsa87"].uniq.join(",")))
    end
    record.call("Beryl client -> openssl s_server", "#{kind} certificate and CertificateVerify", output, [/negotiated: TLSv1\.3/])
  end
  with_beryl_server.call("mldsa87", []) do |port|
    output = client_output(pq_s_client.(port, "-sigalgs", "ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:ed25519", "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "mldsa87 key, client offers no ML-DSA (handshake_failure)", output, [/alert handshake failure/])
  end
  output = pq_s_server.call("mldsa87", []) { |port| client_output(pq_beryl.(port)) }
  record.call("Beryl client -> openssl s_server", "mldsa87 key, Beryl's default schemes (handshake_failure)", output, [/the peer sent the alert HandshakeFailure/])
  # Every part post-quantum: ML-KEM-1024, AES-256-GCM and ML-DSA-87.
  all_post_quantum = ["--groups", "MLKEM1024", "--cipher-suites", "TLS_AES_256_GCM_SHA384"]
  output = with_beryl_server_log.call(all_post_quantum, "mldsa87") do |port|
    client_output(pq_s_client.(port, "-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-sigalgs", "mldsa87", "-ign_eof"), stdin_data: get)
  end
  record.call("openssl s_client -> Beryl server", "MLKEM1024, TLS_AES_256_GCM_SHA384 and mldsa87", output,
              [/Negotiated TLS1\.3 group: MLKEM1024/, /Peer signature type: mldsa87/, /tls: \S+ TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024/, /hello from beryl/])
  output = pq_s_server.call("mldsa87", ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-sigalgs", "mldsa87"]) do |port|
    client_output(pq_beryl.(port, *all_post_quantum, "--signature-schemes", "MlDsa87"))
  end
  record.call("Beryl client -> openssl s_server", "MLKEM1024, TLS_AES_256_GCM_SHA384 and mldsa87", output, [/negotiated: TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024 /])
  # Client certificates with ML-DSA-87 keys, each way.
  pq_client_subject = /#{Regexp.escape(TestCertificates::CLIENT_SUBJECT)} mldsa87/
  with_beryl_server.call("mldsa87", ["--client-verify", "required", "--client-ca", pq_ca, "--signature-schemes", "MlDsa87"]) do |port|
    output = client_output(pq_s_client.(port, "-cert", File.join(work, "client-mldsa87.pem"), "-key", key.("client-mldsa87"), "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server", "mldsa87 client certificate, required", output, [/hello from beryl/, /client=#{pq_client_subject.source}/])
  end
  output = pq_s_server.call("mldsa87", ["-Verify", "1", "-CAfile", pq_ca, "-verify_return_error"]) do |port|
    client_output(pq_beryl.(port, "--signature-schemes", "MlDsa87", "--certificate-chain", chain.("client-mldsa87"), "--private-key", key.("client-mldsa87")))
  end
  record.call("Beryl client -> openssl s_server", "mldsa87 client certificate, -Verify 1", output, [/negotiated: TLSv1\.3/, pq_client_subject])

  # The CNSA 2.0 profile for TLS (draft-becker-cnsa2-tls-profile-07), with
  # `--cnsa-2-profile` on the Beryl end: it connects with a peer that
  # offers what the profile names and with no other.
  cnsa_arguments = ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-sigalgs", "mldsa87"]
  output = with_beryl_server_log.call(["--cnsa-2-profile"], "mldsa87") do |port|
    client_output(pq_s_client.(port, *cnsa_arguments, "-ign_eof"), stdin_data: get)
  end
  record.call("openssl s_client -> Beryl server, CNSA 2.0 profile", "MLKEM1024, TLS_AES_256_GCM_SHA384 and mldsa87", output,
              [/Negotiated TLS1\.3 group: MLKEM1024/, /Peer signature type: mldsa87/, /tls: \S+ TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024/, /hello from beryl/])
  output = with_beryl_server_log.call(["--cnsa-2-profile"], "mldsa87") do |port|
    client_output(pq_s_client.(port, "-ign_eof"), stdin_data: get)
  end
  record.call("openssl s_client -> Beryl server, CNSA 2.0 profile", "OpenSSL's default groups, which leave MLKEM1024 out (handshake_failure)", output, [/alert handshake failure/])
  {"another group alone" => ["-groups", "X25519MLKEM768", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-sigalgs", "mldsa87"],
   "another suite alone" => ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_128_GCM_SHA256", "-sigalgs", "mldsa87"],
   "other signature schemes alone" => ["-groups", "MLKEM1024", "-ciphersuites", "TLS_AES_256_GCM_SHA384", "-sigalgs", "mldsa65:ecdsa_secp256r1_sha256"]}.each do |case_name, arguments|
    with_beryl_server.call("mldsa87", ["--cnsa-2-profile"]) do |port|
      output = client_output(pq_s_client.(port, *arguments, "-ign_eof"), stdin_data: get)
      record.call("openssl s_client -> Beryl server, CNSA 2.0 profile", "#{case_name} (handshake_failure)", output, [/alert handshake failure/])
    end
  end
  output = pq_s_server.call("mldsa87", ["-groups", "MLKEM1024"]) { |port| client_output(pq_beryl.(port, "--cnsa-2-profile")) }
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "an ML-DSA-87 chain, s_server listing MLKEM1024", output, [/negotiated: TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024 /])
  output = pq_s_server.call("mldsa65", ["-groups", "MLKEM1024"]) { |port| client_output(pq_beryl.(port, "--cnsa-2-profile")) }
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "an ML-DSA-65 leaf (handshake_failure)", output, [/the peer sent the alert HandshakeFailure/])
  port = free_port
  pid, = start_server([OPENSSL, "s_server", "-accept", port.to_s, "-cert", File.join(work, "p256.pem"), "-cert_chain", ca, "-key", key.("p256"), "-tls1_3", "-www", "-groups", "MLKEM1024"], port: port)
  begin
    output = client_output([beryl_client, "--host", "localhost", "--connect", "127.0.0.1", "--port", port.to_s, "--ca-certificates", ca, "--cnsa-2-profile"])
  ensure
    stop_server(pid)
  end
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "a P-256 chain (handshake_failure)", output, [/the peer sent the alert HandshakeFailure/])

  # The chain rule (§8.4): an ML-DSA-87 leaf that OpenSSL issued under the
  # P-256 root. OpenSSL reads the profile's signature_algorithms_cert and
  # CertificateRequest and withholds such a chain itself, in both roles,
  # so no connection results before Beryl's own check is reached.
  port = free_port
  pid, _, server_output = start_server([OPENSSL, "s_server", "-accept", port.to_s, "-cert", File.join(work, "mldsa87-under-p256.pem"), "-cert_chain", ca,
                                        "-key", key.("mldsa87-under-p256"), "-tls1_3", "-www", "-groups", "MLKEM1024"], port: port)
  begin
    output = client_output([beryl_client, "--host", "localhost", "--connect", "127.0.0.1", "--port", port.to_s, "--ca-certificates", ca, "--cnsa-2-profile"])
  ensure
    stop_server(pid)
  end
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "an ML-DSA-87 leaf under a P-256 root: s_server withholds it (handshake_failure)",
              output + server_output.read.to_s, [/the peer sent the alert HandshakeFailure/, /no suitable signature algorithm/])
  with_beryl_server.call("mldsa87", ["--cnsa-2-profile", "--client-verify", "required", "--client-ca", ca]) do |port|
    output = client_output(pq_s_client.(port, *cnsa_arguments, "-cert", File.join(work, "client-mldsa87-under-p256.pem"),
                                        "-key", key.("client-mldsa87-under-p256"), "-ign_eof"), stdin_data: get)
    record.call("openssl s_client -> Beryl server, CNSA 2.0 profile", "an ML-DSA-87 client certificate under a P-256 root: s_client withholds it (certificate_required)",
                output, [/alert certificate required/])
  end
  # The same two chains presented by a Beryl peer that is not held to the
  # profile, which sends them, so the profile end's own check answers.
  with_beryl_server.call("mldsa87-under-p256", all_post_quantum) do |port|
    output = client_output([beryl_client, "--host", "localhost", "--connect", "127.0.0.1", "--port", port.to_s, "--ca-certificates", ca, "--cnsa-2-profile"])
    record.call("Beryl client, CNSA 2.0 profile -> Beryl server", "OpenSSL's ML-DSA-87 leaf under a P-256 root (unsupported_certificate)", output,
                [/the CNSA 2\.0 profile is required, and certificate 0 of the chain is not signed with ML-DSA-87/])
  end
  with_beryl_server.call("mldsa87", ["--cnsa-2-profile", "--client-verify", "required", "--client-ca", ca]) do |port|
    output = client_output(pq_beryl.(port, *all_post_quantum, "--signature-schemes", "MlDsa87", "--certificate-chain", chain.("client-mldsa87-under-p256"),
                                     "--private-key", key.("client-mldsa87-under-p256")))
    record.call("Beryl client -> Beryl server, CNSA 2.0 profile", "OpenSSL's ML-DSA-87 client certificate under a P-256 root (unsupported_certificate)", output,
                [/the peer sent the alert UnsupportedCertificate/])
  end
  # §8.4: a profile client with no certificate ends the handshake itself
  # when a certificate is asked for, and a profile client with one connects.
  output = pq_s_server.call("mldsa87", ["-groups", "MLKEM1024", "-Verify", "1", "-CAfile", pq_ca, "-verify_return_error"]) do |port|
    client_output(pq_beryl.(port, "--cnsa-2-profile"))
  end
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "-Verify 1 and no client certificate: the client ends the handshake", output,
              [/the CNSA 2\.0 profile is required, and the server asks for a certificate this client cannot present/])
  output = pq_s_server.call("mldsa87", ["-groups", "MLKEM1024", "-Verify", "1", "-CAfile", pq_ca, "-verify_return_error"]) do |port|
    client_output(pq_beryl.(port, "--cnsa-2-profile", "--certificate-chain", chain.("client-mldsa87"), "--private-key", key.("client-mldsa87")))
  end
  record.call("Beryl client, CNSA 2.0 profile -> openssl s_server", "mldsa87 client certificate, -Verify 1", output,
              [/negotiated: TLSv1\.3 TLS_AES_256_GCM_SHA384 MLKEM1024 /, /cnsa_2_profile=met/, pq_client_subject])
  output = with_beryl_server_log.call(["--cnsa-2-profile", "--client-verify", "required", "--client-ca", pq_ca], "mldsa87") do |port|
    client_output(pq_s_client.(port, *cnsa_arguments, "-cert", File.join(work, "client-mldsa87.pem"), "-key", key.("client-mldsa87"), "-ign_eof"), stdin_data: get)
  end
  record.call("openssl s_client -> Beryl server, CNSA 2.0 profile", "mldsa87 client certificate, required", output,
              [/hello from beryl/, /client=#{pq_client_subject.source}/, /cnsa_2_profile=met/])
  # The switch reads the whole context: a setting that would let a chain
  # from no trusted authority through leaves the example unstarted.
  output = client_output(pq_beryl.(1, "--insecure", "--cnsa-2-profile"))
  record.call("Beryl client, CNSA 2.0 profile", "with --insecure: the profile is not applied and nothing is sent", output,
              [/the CNSA 2\.0 profile cannot be applied to this context: it does not verify the server's certificate/])
  output = client_output([beryl_server, "--port", "0", "--certificate-chain", chain.("mldsa87"), "--private-key", key.("mldsa87"),
                          "--client-verify", "required", "--any-client-chain", "--cnsa-2-profile"])
  record.call("Beryl server, CNSA 2.0 profile", "with a client verifier that accepts any chain: the profile is not applied and it does not listen", output,
              [/the CNSA 2\.0 profile cannot be applied to this context: its client certificate verifier \(Beryl::TLS::InsecureVerifier\) does not validate a chain to a trust anchor/])

  # Google Chrome, headless with its own throwaway profile, trusting the
  # leaf's key by its SPKI hash.
  versions_extra = []
  if (chrome = options[:chrome])
    public_key_pem = run_checked(TOOL_ENVIRONMENT, OPENSSL, "x509", "-in", File.join(work, "p256.pem"), "-pubkey", "-noout")
    spki_der, status = Open3.capture2(TOOL_ENVIRONMENT, OPENSSL, "pkey", "-pubin", "-outform", "DER", stdin_data: public_key_pem, binmode: true)
    raise "openssl pkey failed" unless status.success?
    spki_hash = Base64.strict_encode64(Digest::SHA256.digest(spki_der))
    chrome_version = run_checked({}, chrome, "--version").strip
    versions_extra << chrome_version
    Dir.mktmpdir("beryl-chrome-profile") do |profile|
      output = ""
      has_survivors = false
      pid, port, reader = start_server([beryl_server, "--port", "0", "--certificate-chain", chain.("p256"), "--private-key", key.("p256")],
                                       ready: %r{listening on https://127\.0\.0\.1:(\d+)})
      begin
        output = browser_served_output([chrome, "--headless=new", "--user-data-dir=#{profile}", "--ignore-certificate-errors-spki-list=#{spki_hash}",
                                        "--no-first-run", "--no-default-browser-check", "--disable-extensions", "--disable-background-networking",
                                        "--disable-component-update", "--disable-sync", "--disable-gpu", "--disable-crash-reporter",
                                        "--disable-breakpad", "https://localhost:#{port}/"],
                                       reader, /^tls: /)
      ensure
        stop_server(pid)
        # A helper that left the process group (one that called setsid)
        # would outlive the kill; poll for up to 2 s after SIGKILL before
        # counting any process still naming the profile as a survivor.
        survivors = InteropChromeCleanup.wait_for_exit_or_kill(profile)
        unless survivors.empty?
          output = "#{output}Chrome processes outlived the cell: #{survivors.join(", ")}\n"
          has_survivors = true
        end
      end
      # The server logs a request only after a completed handshake on that
      # connection, so its line is the proof of the negotiated group.
      expected = [/^tls: \S+ TLSv1\.3 \S+ X25519MLKEM768 cnsa_2_profile=missed$/]
      # A line that never appears, so the cell fails and names the reason.
      expected << /no Chrome process outlived the cell/ if has_survivors
      record.call("#{chrome_version} -> Beryl server", "X25519MLKEM768, headless", output, expected)
      File.write(File.join(work, "chrome-cell.log"), output)
      puts output.lines.grep(/^tls: /).map { |line| "    | #{line}" }.join
    end
  end

  # Cloudflare's trace pages, over the internet.
  if options[:cloudflare]
    %w(cloudflare.com pq.cloudflareresearch.com).each do |host|
      output = client_output([beryl_client, "--host", host, "--port", "443", "--path", "/cdn-cgi/trace", "--user-agent", OUTBOUND_USER_AGENT])
      record.call("Beryl client -> Cloudflare", "#{host}/cdn-cgi/trace", output, [/^kex=X25519MLKEM768$/, /negotiated: TLSv1\.3 \S+ X25519MLKEM768 /])
      puts output.lines.grep(/^(kex|tls|http|sni|negotiated)[=:]/).map { |line| "    | #{line}" }.join
    end
  end

  failures = results.reject { |result| result[:ok] }
  versions = [run_checked(TOOL_ENVIRONMENT, OPENSSL, "version").strip, run_checked(TOOL_ENVIRONMENT, CURL, "--version").lines.first.strip,
              run_checked({}, GO, "version").strip, *versions_extra]
  puts "interop: #{results.size} cells, #{results.size - failures.size} ok, #{failures.size} failed"
  puts "tools: #{versions.join("; ")}"
  if (report_path = options[:report])
    File.open(report_path, "w") do |report|
      report.puts "# Beryl TLS 1.3 interop matrix"
      report.puts
      report.puts "Tools: #{versions.join("; ")}. #{results.size} cells, #{failures.size} failed."
      report.puts
      report.puts "| Peers | Case | Result |"
      report.puts "|---|---|---|"
      results.each do |result|
        report.puts "| #{result[:peer]} | #{result[:case_name]} | #{result[:ok] ? "ok" : "FAILED: #{result[:missing].join(", ")}"} |"
      end
    end
  end
  exit(failures.empty? ? 0 : 1)
end
