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

# The pages measured: WINDOW_PAGE_COUNT pages ending *headroom_page_count*
# pages below *frame*, page-aligned, and never under the guard page.
WINDOW_PAGE_COUNT = 8

private def window_below(frame : UInt64, headroom_page_count : Int32) : {UInt64, UInt64}
  stack = Fiber.current.@stack
  page = StackPages.page_bytesize
  lowest = (stack.pointer.address + StackPages::GUARD_BYTESIZE + page - 1) & ~(page - 1)
  finish = (frame - headroom_page_count * page) & ~(page - 1)
  start = Math.max(lowest, finish - WINDOW_PAGE_COUNT * page)
  {start, finish}
end

# The resident bytes in *window*, read into *vector* (allocated beforehand,
# so no collection runs between a release and this reading).
private def resident_bytes(window : {UInt64, UInt64}, vector : Bytes) : Int64
  start, finish = window
  return 0_i64 unless start < finish
  page = StackPages.page_bytesize
  page_count = ((finish - start) // page).to_i
  vector.size.should be >= page_count
  LibStackResidency.mincore(Pointer(Void).new(start), finish - start, vector.to_unsafe).should eq(0)
  vector[0, page_count].count { |entry| entry & 1 == 1 }.to_i64 * page.to_i64
end

describe Beryl::TLS::FiberStackPages do
  {% if flag?(:linux) %}
    it "gives back the stack pages a deep call touched below the caller's frame, and keeps the caller's frame" do
      done = Channel({Int64, Int64, Int64, Bool}).new(1)
      spawn do
        vector = Bytes.new(WINDOW_PAGE_COUNT)
        kept = uninitialized UInt8[512]
        kept.to_slice.fill(0xA5_u8)
        frame_marker = 0
        # Measured below the room the release keeps, plus a page for its own frame.
        window = window_below(pointerof(frame_marker).address, StackPages::KEPT_BELOW_FRAME_PAGE_COUNT + 2)
        # Deep enough to touch every page of the window, at any page size.
        touch_stack(((StackPages::KEPT_BELOW_FRAME_PAGE_COUNT + 2 + WINDOW_PAGE_COUNT + 2) * StackPages.page_bytesize // 1024).to_i)
        before = resident_bytes(window, vector)
        released = StackPages.release_below_current_frame
        after = resident_bytes(window, vector)
        done.send({before, released, after, kept.all?(0xA5_u8)})
      end
      before, released, after, is_frame_intact = done.receive
      before.should eq(WINDOW_PAGE_COUNT * StackPages.page_bytesize)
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
