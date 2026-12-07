# frozen_string_literal: true

require "open3"

# Makes the test certificates the interop matrix and the tlsfuzzer run use,
# with the pinned OpenSSL that scripts/interop/install_tools.rb built: one
# P-256 root and a leaf per key type (p256, rsa, ed25519) for localhost and
# 127.0.0.1, and a second root with an ML-DSA-87 key and a leaf per ML-DSA
# parameter set (`generate_post_quantum`). Each leaf gets KIND.key, KIND.pem and KIND-chain.pem (leaf,
# then root) in the directory; the root is ca.pem. Nothing here is kept in
# the repository.
module TestCertificates
  LIST_OF_KEY_KINDS = {
    "p256" => ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256"],
    "rsa" => ["-newkey", "rsa:2048"],
    "ed25519" => ["-newkey", "ed25519"],
  }.freeze

  LEAF_EXTENSIONS = <<~EXT
    basicConstraints=critical,CA:FALSE
    keyUsage=critical,digitalSignature
    extendedKeyUsage=serverAuth
    subjectAltName=DNS:localhost,IP:127.0.0.1
    authorityKeyIdentifier=keyid
    subjectKeyIdentifier=hash
  EXT

  def self.generate(openssl, environment, directory)
    run(environment, openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
        "-keyout", "ca.key", "-out", "ca.pem", "-days", "30", "-subj", "/CN=Beryl Interop Root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", chdir: directory)
    File.write(File.join(directory, "leaf.ext"), LEAF_EXTENSIONS)
    LIST_OF_KEY_KINDS.each do |kind, key_arguments|
      run(environment, openssl, "req", *key_arguments, "-nodes", "-keyout", "#{kind}.key", "-out", "#{kind}.csr",
          "-subj", "/CN=localhost", chdir: directory)
      run(environment, openssl, "x509", "-req", "-in", "#{kind}.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
          "-CAcreateserial", "-out", "#{kind}.pem", "-days", "20", "-extfile", "leaf.ext", chdir: directory)
      File.write(File.join(directory, "#{kind}-chain.pem"),
                 File.read(File.join(directory, "#{kind}.pem")) + File.read(File.join(directory, "ca.pem")))
    end
  end

  CLIENT_EXTENSIONS = <<~EXT
    basicConstraints=critical,CA:FALSE
    keyUsage=critical,digitalSignature
    extendedKeyUsage=clientAuth
    authorityKeyIdentifier=keyid
    subjectKeyIdentifier=hash
  EXT

  # The client subject the interop cells look for in the server's answer.
  CLIENT_SUBJECT = "CN=Beryl Interop Client"

  # Makes a client certificate (extended key usage clientAuth, no subject
  # alternative name) from the root `generate` made in *directory*. Without
  # *kind* it is P-256 with subject CLIENT_SUBJECT, in client.key,
  # client.pem and client-chain.pem (leaf, then root). With a *kind* of
  # LIST_OF_KEY_KINDS its key is of that type and its subject is
  # "CLIENT_SUBJECT KIND", in client-KIND.key, client-KIND.pem and
  # client-KIND-chain.pem.
  def self.generate_client(openssl, environment, directory, kind: nil)
    name = kind ? "client-#{kind}" : "client"
    subject = kind ? "#{CLIENT_SUBJECT} #{kind}" : CLIENT_SUBJECT
    key_arguments = LIST_OF_KEY_KINDS.fetch(kind || "p256")
    File.write(File.join(directory, "client.ext"), CLIENT_EXTENSIONS)
    run(environment, openssl, "req", *key_arguments, "-nodes", "-keyout", "#{name}.key",
        "-out", "#{name}.csr", "-subj", "/#{subject}", chdir: directory)
    run(environment, openssl, "x509", "-req", "-in", "#{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
        "-out", "#{name}.pem", "-days", "20", "-extfile", "client.ext", chdir: directory)
    File.write(File.join(directory, "#{name}-chain.pem"),
               File.read(File.join(directory, "#{name}.pem")) + File.read(File.join(directory, "ca.pem")))
  end

  # The ML-DSA parameter sets and OpenSSL's names for their keys.
  LIST_OF_POST_QUANTUM_KEY_KINDS = { "mldsa44" => "ML-DSA-44", "mldsa65" => "ML-DSA-65", "mldsa87" => "ML-DSA-87" }.freeze

  # Makes a second root, with an ML-DSA-87 key (pq-ca.pem), and under it a
  # leaf of each ML-DSA parameter set for localhost and 127.0.0.1
  # (KIND.key, KIND.pem and KIND-chain.pem, leaf then root) and one
  # ML-DSA-87 client certificate (client-mldsa87.*), and an ML-DSA-87 server
  # leaf and client certificate under the P-256 root
  # (mldsa87-under-p256.*, client-mldsa87-under-p256.*). `generate` runs first:
  # it writes the leaf's extension file. OpenSSL writes each private key in
  # the "both" form of RFC 9881 §6 (seed and expanded key).
  def self.generate_post_quantum(openssl, environment, directory)
    run(environment, openssl, "req", "-x509", "-newkey", "ML-DSA-87", "-nodes",
        "-keyout", "pq-ca.key", "-out", "pq-ca.pem", "-days", "30", "-subj", "/CN=Beryl Interop Post-Quantum Root",
        "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign", chdir: directory)
    LIST_OF_POST_QUANTUM_KEY_KINDS.each do |kind, algorithm|
      run(environment, openssl, "req", "-newkey", algorithm, "-nodes", "-keyout", "#{kind}.key", "-out", "#{kind}.csr",
          "-subj", "/CN=localhost", chdir: directory)
      run(environment, openssl, "x509", "-req", "-in", "#{kind}.csr", "-CA", "pq-ca.pem", "-CAkey", "pq-ca.key",
          "-CAcreateserial", "-out", "#{kind}.pem", "-days", "20", "-extfile", "leaf.ext", chdir: directory)
      File.write(File.join(directory, "#{kind}-chain.pem"),
                 File.read(File.join(directory, "#{kind}.pem")) + File.read(File.join(directory, "pq-ca.pem")))
    end
    File.write(File.join(directory, "client.ext"), CLIENT_EXTENSIONS)
    run(environment, openssl, "req", "-newkey", "ML-DSA-87", "-nodes", "-keyout", "client-mldsa87.key",
        "-out", "client-mldsa87.csr", "-subj", "/#{CLIENT_SUBJECT} mldsa87", chdir: directory)
    run(environment, openssl, "x509", "-req", "-in", "client-mldsa87.csr", "-CA", "pq-ca.pem", "-CAkey", "pq-ca.key", "-CAcreateserial",
        "-out", "client-mldsa87.pem", "-days", "20", "-extfile", "client.ext", chdir: directory)
    File.write(File.join(directory, "client-mldsa87-chain.pem"),
               File.read(File.join(directory, "client-mldsa87.pem")) + File.read(File.join(directory, "pq-ca.pem")))
    # ML-DSA-87 leaves whose issuer is the P-256 root: the key is the one
    # the CNSA 2.0 profile names and the chain is one it refuses (§8.4).
    { "mldsa87-under-p256" => ["/CN=localhost", "leaf.ext"],
      "client-mldsa87-under-p256" => ["/#{CLIENT_SUBJECT} mldsa87 under p256", "client.ext"] }.each do |name, (subject, extension_file)|
      run(environment, openssl, "req", "-newkey", "ML-DSA-87", "-nodes", "-keyout", "#{name}.key", "-out", "#{name}.csr",
          "-subj", subject, chdir: directory)
      run(environment, openssl, "x509", "-req", "-in", "#{name}.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-CAcreateserial",
          "-out", "#{name}.pem", "-days", "20", "-extfile", extension_file, chdir: directory)
      File.write(File.join(directory, "#{name}-chain.pem"),
                 File.read(File.join(directory, "#{name}.pem")) + File.read(File.join(directory, "ca.pem")))
    end
  end

  def self.run(environment, *command, chdir:)
    output, status = Open3.capture2e(environment, *command, chdir: chdir)
    raise "failed (#{status.exitstatus}): #{command.join(" ")}\n#{output}" unless status.success?

    output
  end
end
