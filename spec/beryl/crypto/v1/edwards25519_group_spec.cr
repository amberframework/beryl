require "../../../spec_helper"

private alias Group = Beryl::Crypto::V1::Edwards25519Group
private alias Point = Beryl::Crypto::V1::Edwards25519Group::Point
private alias Window = StaticArray(Beryl::Crypto::V1::Edwards25519Group::Point, 16)

private WINDOW_BYTESIZE = sizeof(StaticArray(Beryl::Crypto::V1::Edwards25519Group::Point, 16))
private GUARD_BYTE      = 0xa5_u8

# [j * 16^i]B for every window i and entry j, built by ordinary point
# addition only: entry j is entry j - 1 plus the window's base, and the next
# window's base, 16 times this one, is entry 15 plus the base once more. The
# production builder moves between windows by doubling four times instead,
# so the two sequences reach each base by different arithmetic.
private def encoded_window_entries_by_addition : Array(Array(Bytes))
  base = Group.base_point
  Array(Array(Bytes)).new(64) do
    entries = [Point.neutral]
    1_u8.upto(15_u8) { |index| entries << entries[index - 1_u8].add(base) }
    base = entries[15].add(base)
    entries.map(&.encode)
  end
end

private def encoded_entries(window : Window) : Array(Bytes)
  window.to_a.map(&.encode)
end

# A 32-byte little-endian scalar whose only nonzero 4-bit window is
# *window_index*, holding *nibble*.
private def scalar_with_one_nibble(window_index : UInt8, nibble : UInt8) : Bytes
  scalar = Bytes.new(32)
  scalar[window_index >> 1] = nibble << ((window_index & 1_u8) * 4_u8)
  scalar
end

private def guard_intact?(guard : Pointer(Window)) : Bool
  Slice.new(guard.as(UInt8*), WINDOW_BYTESIZE).all?(GUARD_BYTE)
end

describe Beryl::Crypto::V1::Edwards25519Group do
  describe ".base_point_window_tables" do
    it "publishes exactly 64 windows" do
      Group.base_point_window_tables.size.should eq(64)
    end

    it "starts every window with the neutral element and then that window's base, 16^i B" do
      expected = encoded_window_entries_by_addition
      neutral = Point.neutral.encode
      Group.base_point_window_tables.each_with_index do |window, window_index|
        window[0].encode.should eq(neutral)
        window[1].encode.should eq(expected[window_index][1])
      end
    end

    it "ends each window at 15 times its base, and the next window's base is 16 times it" do
      tables = Group.base_point_window_tables
      0_u8.upto(62_u8) do |window_index|
        current_window = tables[window_index]
        next_window = tables[window_index + 1_u8]
        current_window[15].add(current_window[1]).encode.should eq(next_window[1].encode)
        next_window[0].encode.should eq(Point.neutral.encode)
      end
    end

    it "matches all 1,024 entries built by ordinary point addition" do
      expected = encoded_window_entries_by_addition
      tables = Group.base_point_window_tables
      tables.each_with_index do |window, window_index|
        encoded_entries(window).should eq(expected[window_index])
      end
    end
  end

  describe ".write_base_point_window_tables" do
    it "fills exactly 64 windows, ending at window 63 entry 15, and writes nothing on either side" do
      storage = Pointer(Window).malloc(66)
      Slice.new(storage.as(UInt8*), WINDOW_BYTESIZE * 66).fill(GUARD_BYTE)
      list_of_windows = storage + 1

      Group.write_base_point_window_tables(list_of_windows).should eq(64_u8)

      guard_intact?(storage).should be_true
      guard_intact?(storage + 65).should be_true
      expected = encoded_window_entries_by_addition
      64_u8.times do |window_index|
        encoded_entries(list_of_windows[window_index]).should eq(expected[window_index])
      end
      list_of_windows[63][15].encode.should eq(expected[63][15])
    end

    it "keeps the first window intact once every later window is written" do
      storage = Pointer(Window).malloc(64)
      Group.write_base_point_window_tables(storage)
      encoded_entries(storage[0]).should eq(encoded_window_entries_by_addition[0])
    end
  end

  describe ".multiply_base" do
    it "agrees with the windowed double-and-add multiplication for every nibble alone in every window" do
      multiples = Group.base_point_multiples
      64_u8.times do |window_index|
        0_u8.upto(15_u8) do |nibble|
          scalar = scalar_with_one_nibble(window_index, nibble)
          Group.multiply_base(scalar).encode.should eq(Group.multiply_constant_time(scalar, multiples).encode)
        end
      end
    end

    it "reads the low and high nibble of the final byte, window 62 and window 63" do
      multiples = Group.base_point_multiples
      expected = encoded_window_entries_by_addition
      {62_u8, 63_u8}.each do |window_index|
        scalar = scalar_with_one_nibble(window_index, 15_u8)
        product = Group.multiply_base(scalar).encode
        product.should eq(expected[window_index][15])
        product.should eq(Group.multiply_constant_time(scalar, multiples).encode)
      end
    end
  end
end
