require "./protocol"
require "../certificates"

module Beryl::TLS
  # The Commercial National Security Algorithm Suite 2.0 profile for TLS 1.3
  # (draft-becker-cnsa2-tls-profile-07): the one cipher suite, key exchange
  # group and signature scheme it names, and the rule its certificates meet.
  #
  # `Context#require_cnsa_2_profile` applies it to a context. Meeting this
  # profile's negotiation rules is not a validation: use in a national
  # security system also needs validated modules, which Beryl is not.
  module Cnsa2Profile
    # §7.1: TLS_AES_256_GCM_SHA384, and no other suite.
    CIPHER_SUITE = CipherSuite::TLS_AES_256_GCM_SHA384
    # §7.2: ML-KEM-1024 on its own, for supported_groups and for key_share.
    GROUP = NamedGroup::MLKEM1024
    # §8.1, §8.2, §8.3 and §8.5: ML-DSA-87, for signature_algorithms,
    # signature_algorithms_cert, CertificateRequest and CertificateVerify.
    SIGNATURE_SCHEME = SignatureScheme::MlDsa87

    # Returns why *list_of_certificates* (a chain as sent: the leaf first)
    # does not meet §8.4 and §8.5, or nil when it does: the leaf's key is
    # ML-DSA-87, since it signs CertificateVerify, and every certificate is
    # signed with ML-DSA-87.
    def self.chain_violation(list_of_certificates : Array(Certificates::Certificate)) : String?
      leaf = list_of_certificates.first? || return "no certificate was presented"
      unless leaf.subject_public_key_info.verification_key.is_a?(Crypto::V1::MLDSA87::VerificationKey)
        return "the leaf certificate's key is not an ML-DSA-87 key"
      end
      list_of_certificates.each_with_index do |certificate, index|
        unless certificate.signature_algorithm.scheme.ml_dsa87?
          return "certificate #{index} of the chain is not signed with ML-DSA-87"
        end
      end
      nil
    end
  end
end
