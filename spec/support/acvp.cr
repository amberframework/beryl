require "json"

# The NIST ACVP vector sets this suite reads (usnistgov/ACVP-Server,
# `gen-val/json-files`), as typed structures. A vector set is a pair of
# files: `prompt.json` holds each case's inputs and `expectedResults.json`
# its answers, matched by test group id and test case id. Field names follow
# the ML-KEM JSON specification (draft-celi-acvp-ml-kem); a field a case
# does not carry reads as the empty string.
module Acvp
  struct VectorSet(G)
    include JSON::Serializable

    getter algorithm : String = ""
    getter mode : String = ""
    getter revision : String = ""

    @[JSON::Field(key: "testGroups")]
    getter list_of_test_groups : Array(G) = [] of G
  end

  struct MlKemPromptTest
    include JSON::Serializable

    @[JSON::Field(key: "tcId")]
    getter test_case_id : Int32 = 0
    getter d : String = ""
    getter z : String = ""
    @[JSON::Field(key: "ek")]
    getter encapsulation_key : String = ""
    @[JSON::Field(key: "dk")]
    getter decapsulation_key : String = ""
    @[JSON::Field(key: "m")]
    getter message : String = ""
    @[JSON::Field(key: "c")]
    getter ciphertext : String = ""
  end

  struct MlKemPromptGroup
    include JSON::Serializable

    @[JSON::Field(key: "tgId")]
    getter test_group_id : Int32 = 0
    @[JSON::Field(key: "testType")]
    getter test_type : String = ""
    @[JSON::Field(key: "parameterSet")]
    getter parameter_set : String = ""
    # encapDecap only: encapsulation, decapsulation, encapsulationKeyCheck
    # or decapsulationKeyCheck.
    getter function : String = ""
    @[JSON::Field(key: "tests")]
    getter list_of_tests : Array(MlKemPromptTest) = [] of MlKemPromptTest
  end

  struct MlKemExpectedTest
    include JSON::Serializable

    @[JSON::Field(key: "tcId")]
    getter test_case_id : Int32 = 0
    @[JSON::Field(key: "ek")]
    getter encapsulation_key : String = ""
    @[JSON::Field(key: "dk")]
    getter decapsulation_key : String = ""
    @[JSON::Field(key: "c")]
    getter ciphertext : String = ""
    @[JSON::Field(key: "k")]
    getter shared_secret : String = ""
    @[JSON::Field(key: "testPassed")]
    getter test_passed : Bool? = nil
  end

  struct MlKemExpectedGroup
    include JSON::Serializable

    @[JSON::Field(key: "tgId")]
    getter test_group_id : Int32 = 0
    @[JSON::Field(key: "tests")]
    getter list_of_tests : Array(MlKemExpectedTest) = [] of MlKemExpectedTest
  end
end

# The NIST ACVP ML-DSA vector sets (FIPS 204). Field names follow the ML-DSA
# JSON specification (draft-celi-acvp-ml-dsa); a field a case does not
# carry reads as the empty string.
module Acvp
  struct MlDsaPromptTest
    include JSON::Serializable

    @[JSON::Field(key: "tcId")]
    getter test_case_id : Int32 = 0
    getter seed : String = ""
    @[JSON::Field(key: "pk")]
    getter verification_key : String = ""
    @[JSON::Field(key: "sk")]
    getter signing_key : String = ""
    getter message : String = ""
    getter context : String = ""
    @[JSON::Field(key: "mu")]
    getter message_representative : String = ""
    @[JSON::Field(key: "rnd")]
    getter randomness : String = ""
    getter signature : String = ""
  end

  struct MlDsaPromptGroup
    include JSON::Serializable

    @[JSON::Field(key: "tgId")]
    getter test_group_id : Int32 = 0
    @[JSON::Field(key: "parameterSet")]
    getter parameter_set : String = ""
    # sigGen only: whether rnd is 32 zero bytes.
    getter? deterministic : Bool = false
    # "external" (ML-DSA.Sign, with a context) or "internal"
    # (ML-DSA.Sign_internal, on M′ or on μ).
    @[JSON::Field(key: "signatureInterface")]
    getter signature_interface : String = ""
    # External only: "pure" (ML-DSA) or "preHash" (HashML-DSA).
    @[JSON::Field(key: "preHash")]
    getter pre_hash : String = ""
    # Internal only: whether the case gives μ in place of the message.
    @[JSON::Field(key: "externalMu")]
    getter? external_mu : Bool = false
    @[JSON::Field(key: "tests")]
    getter list_of_tests : Array(MlDsaPromptTest) = [] of MlDsaPromptTest

    # A short name for the group's interface, for the count table.
    def interface_name : String
      if signature_interface == "external"
        "external #{pre_hash}"
      elsif external_mu?
        "internal, external μ"
      else
        "internal"
      end
    end
  end

  struct MlDsaExpectedTest
    include JSON::Serializable

    @[JSON::Field(key: "tcId")]
    getter test_case_id : Int32 = 0
    @[JSON::Field(key: "pk")]
    getter verification_key : String = ""
    @[JSON::Field(key: "sk")]
    getter signing_key : String = ""
    getter signature : String = ""
    @[JSON::Field(key: "testPassed")]
    getter test_passed : Bool? = nil
  end

  struct MlDsaExpectedGroup
    include JSON::Serializable

    @[JSON::Field(key: "tgId")]
    getter test_group_id : Int32 = 0
    @[JSON::Field(key: "tests")]
    getter list_of_tests : Array(MlDsaExpectedTest) = [] of MlDsaExpectedTest
  end
end
