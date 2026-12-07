# TEMPORARY (investigation, draft pull request #75): inputs for the
# ChaCha20 experiments, read from the environment once per process, outside
# every timed block. Not for merging.
class TimingLeakMeasurement
  # Means and signed t of the uncut data of the last run.
  def summary_of_last_run : String
    first = @statistics_of_first_class[0]
    second = @statistics_of_second_class[0]
    "uncut mean first class #{first.mean.round(3)} ns, second class #{second.mean.round(3)} ns, " \
    "signed uncut t #{welch_t(first, second).round(2)}"
  end
end

module ExperimentInput
  # Bytes from the hex in *variable*; "random" (or unset with *default*
  # nil) gives nil, meaning fresh random bytes in every slot.
  def self.bytes(variable : String, bytesize : Int32, default : String?) : Bytes?
    text = ENV[variable]? || default
    return nil if text.nil? || text == "random"
    return Random::Secure.random_bytes(bytesize) if text == "fixed-random"
    decoded = text.hexbytes
    raise ArgumentError.new("#{variable} must be #{bytesize} bytes") unless decoded.size == bytesize
    decoded
  end

  # Writes every slot once by the same copy: *first_value* (or fresh random
  # bytes) for the first class, *second_value* (or fresh random bytes) for
  # the second.
  def self.fill(storage : Bytes, slot_bytesize : Int32, first_value : Bytes?, second_value : Bytes?, random_source : Bytes,
                list_of_classes : Array(Bool), generator : Random::PCG32) : Nil
    generator.random_bytes(random_source)
    list_of_classes.each_with_index do |is_second_class, slot|
      source = is_second_class ? second_value : first_value
      source ||= HmacTimingCheck.slot_of(random_source, slot, slot_bytesize)
      source.copy_to(HmacTimingCheck.slot_of(storage, slot, slot_bytesize))
    end
  end

  def self.label : String
    ENV["BERYL_EXPERIMENT_LABEL"]? || "unlabeled"
  end
end
