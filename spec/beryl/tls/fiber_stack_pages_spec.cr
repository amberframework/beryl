require "../../spec_helper"

private lib LibStackResidency
  fun mincore(address : Void*, length : LibC::SizeT, vector : UInt8*) : LibC::Int
end

# Touches about *depth* KiB of stack, one KiB per frame.
private def touch_stack(depth : Int32) : Int32
  frame = uninitialized UInt8[1024]
  frame.to_slice.fill(depth.to_u8!)
  return frame[0].to_i32 if depth <= 1
  touch_stack(depth - 1) + frame[1023].to_i32
end

# The resident bytes of the current fiber's stack below the caller's frame.
private def resident_bytes_below_frame : Int64
  stack = Fiber.current.@stack
  frame_marker = 0
  start = stack.pointer.address + Beryl::TLS::FiberStackPages::PAGE_BYTESIZE
  finish = (pointerof(frame_marker).address - Beryl::TLS::FiberStackPages::KEPT_BELOW_FRAME_BYTESIZE) & ~(Beryl::TLS::FiberStackPages::PAGE_BYTESIZE.to_u64 - 1)
  return 0_i64 unless start < finish
  bytesize = finish - start
  page_count = bytesize // Beryl::TLS::FiberStackPages::PAGE_BYTESIZE
  vector = Bytes.new(page_count)
  LibStackResidency.mincore(Pointer(Void).new(start), bytesize, vector.to_unsafe).should eq(0)
  vector.count { |page| page & 1 == 1 }.to_i64 * Beryl::TLS::FiberStackPages::PAGE_BYTESIZE
end

describe Beryl::TLS::FiberStackPages do
  {% if flag?(:linux) %}
    it "gives back the stack pages a deep call touched below the caller's frame" do
      done = Channel({Int64, Int64, Int64}).new(1)
      spawn do
        touch_stack(64)
        before = resident_bytes_below_frame
        released = Beryl::TLS::FiberStackPages.release_below_current_frame
        done.send({before, released, resident_bytes_below_frame})
      end
      before, released, after = done.receive
      before.should be >= 48 * 1024
      released.should be > 0
      after.should be <= Beryl::TLS::FiberStackPages::PAGE_BYTESIZE
    end
  {% else %}
    it "does nothing outside Linux" do
      Beryl::TLS::FiberStackPages.release_below_current_frame.should eq(0)
    end
  {% end %}

  it "leaves the fiber able to call deep again" do
    done = Channel(Int32).new(1)
    spawn do
      touch_stack(64)
      Beryl::TLS::FiberStackPages.release_below_current_frame
      done.send(touch_stack(64))
    end
    done.receive.should be > 0
  end
end
