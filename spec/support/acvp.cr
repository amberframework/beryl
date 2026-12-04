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
