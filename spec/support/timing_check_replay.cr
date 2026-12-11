# What a timing check prints so that a failure can be run again on the same
# inputs.
#
# Every timing check draws everything it measures from one generator: the
# key, the fixed input of the first class, the class of each slot and each
# random input. The generator is seeded with `SEED` and the check's own
# stream number, so a run started with the seed a failure printed
# (`BERYL_CONSTANT_TIME_SEED=0x…`) lays out the same key, the same fixed
# input and the same sequence of classes and inputs. Randomness the library
# draws for itself (the blinding of the ECDSA nonce inversion, the X25519
# ladder's random starting point) stays fresh on purpose and is not replayed.
#
#     BERYL_CONSTANT_TIME_SEED=0x0123456789abcdef crystal-alpha spec --release --tag constant_time spec/constant_time/public_key_timing_spec.cr
class TimingCheckReplay
  # Inputs up to this size are printed whole; longer ones by their SHA-256.
  PRINTED_INPUT_BYTESIZE = 64

  # Raised when `BERYL_CONSTANT_TIME_SEED` does not hold a 64-bit seed.
  class InvalidSeed < ArgumentError
  end

  # The seed of this process: `BERYL_CONSTANT_TIME_SEED` (decimal or 0x hex)
  # when it is set, otherwise a fresh random one.
  SEED = seed_from_environment

  private def self.seed_from_environment : UInt64
    if seed_text = ENV["BERYL_CONSTANT_TIME_SEED"]?
      parse_seed(seed_text)
    else
      Random::Secure.rand(UInt64)
    end
  end

  # Reads a seed written as `seed_text` writes it (0x and 16 hex digits),
  # or in decimal. Raises `InvalidSeed` for anything else, including a value
  # of 2^64 or more.
  def self.parse_seed(seed_text : String) : UInt64
    seed_text.to_u64?(prefix: true) ||
      raise InvalidSeed.new("BERYL_CONSTANT_TIME_SEED must be a 64-bit seed in decimal or 0x hex, not #{seed_text.inspect}")
  end

  # Raised when a second check takes a stream another check of this process
  # already took (`claim`).
  class StreamClaimed < Exception
  end

  # The streams the checks of this process took. The timing checks run one
  # after another in one fiber.
  @@list_of_claimed_streams = Set(UInt64).new

  # Records that a check draws from *stream*, and raises `StreamClaimed`
  # when one already did.
  def self.claim(stream : UInt64) : Nil
    unless @@list_of_claimed_streams.add?(stream)
      raise StreamClaimed.new("timing-check stream #{stream} is already taken by another check")
    end
  end

  # Claims *stream* (`claim`) and returns its generator: what every check
  # and every shared input uses, so no two draw the same values.
  def self.claimed_generator(stream : UInt64) : Random::PCG32
    claim(stream)
    generator(stream)
  end

  # The generator of the check numbered *stream*, without claiming it (for
  # specs of the replay itself).
  def self.generator(stream : UInt64) : Random::PCG32
    Random::PCG32.new(SEED, stream)
  end

  # *seed* as the environment variable takes it.
  def self.seed_text(seed : UInt64 = SEED) : String
    "0x%016x" % seed
  end

  getter stream : UInt64
  getter list_of_inputs = [] of {String, String}
  # What the two classes are, as the check's report names them.
  property class_description = ""

  def initialize(@stream : UInt64 = 0_u64)
  end

  # Records the input named *name* (a key, a digest, a fixed ciphertext),
  # so a failure prints it beside the seed.
  def note(name : String, bytes : Bytes) : Nil
    printed = if bytes.size <= PRINTED_INPUT_BYTESIZE
                bytes.hexstring
              else
                "#{bytes.size} bytes, SHA-256 #{Beryl::Crypto::V1::SHA256.digest(bytes).hexstring}"
              end
    @list_of_inputs << {name, printed}
  end

  # Draws *bytesize* bytes for the input named *name* from *generator*, the
  # check's own, and records them.
  def draw(name : String, bytesize : Int32, generator : Random::PCG32) : Bytes
    bytes = Bytes.new(bytesize)
    generator.random_bytes(bytes)
    note(name, bytes)
    bytes
  end

  # Records an input that is described rather than printed.
  def note(name : String, description : String) : Nil
    @list_of_inputs << {name, description}
  end

  # The seed and stream, which every report line carries.
  def seed_and_stream : String
    "seed #{TimingCheckReplay.seed_text}, stream #{@stream}"
  end

  # The full replay line a failed check prints: how to rerun it, what the
  # two classes were and every recorded input.
  def message : String
    String.build do |text|
      text << "replay with BERYL_CONSTANT_TIME_SEED=" << TimingCheckReplay.seed_text
      text << " (stream " << @stream << "); classes: " << @class_description
      @list_of_inputs.each do |name, printed|
        text << "; " << name << ": " << printed
      end
    end
  end
end
