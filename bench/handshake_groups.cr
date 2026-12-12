# Handshake time of Beryl to Beryl over loopback TCP, by key exchange
# group:
#
#     crystal-alpha build --release -Dwithout_openssl bench/handshake_groups.cr -o handshake_groups
#     ./handshake_groups
#
# Four cases:
# - "hybrid to hybrid": both ends on the defaults, so X25519MLKEM768.
# - "both shares to X25519 only": the default client (shares for
#   X25519MLKEM768 and X25519) to a server that offers X25519 alone, which
#   picks X25519 from the first ClientHello.
# - "hybrid only, HelloRetryRequest to X25519": a client that sends only an
#   X25519MLKEM768 share to the X25519-only server, which asks for X25519
#   with a HelloRetryRequest.
# - "defaults to secp384r1 only, HelloRetryRequest": the default client to
#   a server that takes secp384r1 alone, which asks for it with a
#   HelloRetryRequest.
#
# A handshake is timed from the client's TCP connect until the client has
# read the server's first application byte, so the server's whole flight
# and the client's Finished are inside it. Both ends run in this one
# process, in fibers of one thread, so a handshake's time is the sum of
# both ends' work plus loopback latency. Each case runs
# BERYL_BENCH_HANDSHAKES handshakes (200) after 10 untimed ones, with a
# P-256 certificate, session resumption off (a fresh client context each
# time), and prints the median and the 10th and 90th percentiles. Log
# lines (the warning each classical connection writes) are turned off so
# that only the table is printed.
require "socket"
require "../src/beryl"
require "../spec/support/der_writer"
require "../spec/support/rsa_key_components"
require "../spec/support/test_certificate_authority"

alias TLS = Beryl::TLS

Log.setup(:none)

# One measured case: its name and how the two contexts are set.
record HandshakeCase, name : String, list_of_server_groups : Array(TLS::NamedGroup),
  list_of_client_key_share_groups : Array(TLS::NamedGroup)

handshake_count = (ENV["BERYL_BENCH_HANDSHAKES"]? || "200").to_i
authority = TestCertificateAuthority::Authority.new
certified_key = authority.issue(TestCertificateAuthority::KeyKind::P256)
list_of_cases = [
  HandshakeCase.new("hybrid to hybrid", TLS::Context::Server.new.list_of_groups, TLS::Context::Client.new.list_of_key_share_groups),
  HandshakeCase.new("both shares to X25519 only", [TLS::NamedGroup::X25519], TLS::Context::Client.new.list_of_key_share_groups),
  HandshakeCase.new("hybrid only, HelloRetryRequest to X25519", [TLS::NamedGroup::X25519], [TLS::NamedGroup::X25519MLKEM768]),
  HandshakeCase.new("defaults to secp384r1 only, HelloRetryRequest", [TLS::NamedGroup::Secp384r1], TLS::Context::Client.new.list_of_key_share_groups),
]

# The value at *fraction* of the sorted *list_of_spans*.
def percentile(list_of_spans : Array(Time::Span), fraction : Float64) : Time::Span
  list_of_spans[((list_of_spans.size - 1) * fraction).round.to_i]
end

STDOUT.puts "| Case | Negotiated | Median | 10th percentile | 90th percentile |"
STDOUT.puts "|---|---|---|---|---|"
list_of_cases.each do |handshake_case|
  server_context = TLS::Context::Server.new
  server_context.certified_key = certified_key
  server_context.list_of_groups = handshake_case.list_of_server_groups
  tcp_server = TCPServer.new("127.0.0.1", 0)
  port = tcp_server.local_address.port
  spawn do
    while tcp = tcp_server.accept?
      tcp.tcp_nodelay = true
      tls = TLS::Socket::Server.new(tcp, server_context, sync_close: true)
      tls.print "x"
      tls.flush
      tls.close
    end
  end

  negotiated_group = nil
  list_of_spans = [] of Time::Span
  (handshake_count + 10).times do |index|
    client_context = TLS::Context::Client.new
    client_context.trust_store = authority.trust_store
    client_context.list_of_key_share_groups = handshake_case.list_of_client_key_share_groups
    started = Time.instant
    tcp = TCPSocket.new("127.0.0.1", port)
    tcp.tcp_nodelay = true
    client = TLS::Socket::Client.new(tcp, client_context, sync_close: true, hostname: "localhost")
    client.read_byte
    span = Time.instant - started
    negotiated_group = client.group
    client.close
    list_of_spans << span if index >= 10
  end
  tcp_server.close

  list_of_spans.sort!
  STDOUT.puts "| #{handshake_case.name} | #{negotiated_group} | #{percentile(list_of_spans, 0.5).total_microseconds.round.to_i} µs | " \
              "#{percentile(list_of_spans, 0.1).total_microseconds.round.to_i} µs | #{percentile(list_of_spans, 0.9).total_microseconds.round.to_i} µs |"
end
