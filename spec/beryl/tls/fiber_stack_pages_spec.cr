require "../../spec_helper"

private lib LibStackResidency
  fun mincore(address : Void*, length : LibC::SizeT, vector : UInt8*) : LibC::Int
end

private alias StackPages = Beryl::TLS::FiberStackPages

# Touches about *depth* KiB of stack, one KiB per frame.
private def touch_stack(depth : Int32) : Int32
  frame = uninitialized UInt8[1024]
  frame.to_slice.fill(depth.to_u8!)
  return frame[0].to_i32 if depth <= 1
  touch_stack(depth - 1) + frame[1023].to_i32
end

# The address range of the current fiber's stack from above its guard page
# to *headroom_page_count* pages below *frame*, page-aligned.
private def range_below(frame : UInt64, headroom_page_count : Int32) : {UInt64, UInt64}
  stack = Fiber.current.@stack
  page = StackPages.page_bytesize
  start = (stack.pointer.address + StackPages::GUARD_BYTESIZE + page - 1) & ~(page - 1)
  finish = (frame - headroom_page_count * page) & ~(page - 1)
  {start, finish}
end

# The resident bytes in *range*, read into *vector* (allocated beforehand,
# so no collection runs between a release and this reading).
private def resident_bytes(range : {UInt64, UInt64}, vector : Bytes) : Int64
  start, finish = range
  return 0_i64 unless start < finish
  page = StackPages.page_bytesize
  page_count = ((finish - start) // page).to_i
  LibStackResidency.mincore(Pointer(Void).new(start), finish - start, vector.to_unsafe).should eq(0)
  vector[0, page_count].count { |entry| entry & 1 == 1 }.to_i64 * page.to_i64
end

describe Beryl::TLS::FiberStackPages do
  {% if flag?(:linux) %}
    it "gives back the stack pages a deep call touched below the caller's frame, and keeps the caller's frame" do
      done = Channel({Int64, Int64, Int64, Bool}).new(1)
      spawn do
        vector = Bytes.new(1024)
        kept = uninitialized UInt8[512]
        kept.to_slice.fill(0xA5_u8)
        frame_marker = 0
        # Measured below the room the release keeps, plus a page for its own frame.
        range = range_below(pointerof(frame_marker).address, StackPages::KEPT_BELOW_FRAME_PAGE_COUNT + 2)
        touch_stack(64)
        before = resident_bytes(range, vector)
        released = StackPages.release_below_current_frame
        after = resident_bytes(range, vector)
        done.send({before, released, after, kept.all?(0xA5_u8)})
      end
      before, released, after, is_frame_intact = done.receive
      before.should be >= 32 * 1024
      released.should be > 0
      after.should eq(0)
      is_frame_intact.should be_true
    end
  {% else %}
    it "does nothing outside Linux" do
      StackPages.release_below_current_frame.should eq(0)
    end
  {% end %}

  it "leaves the fiber able to call deep again" do
    done = Channel(Int32).new(1)
    spawn do
      touch_stack(64)
      StackPages.release_below_current_frame
      done.send(touch_stack(64))
    end
    done.receive.should be > 0
  end
end
