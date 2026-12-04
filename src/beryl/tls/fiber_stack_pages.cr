module Beryl::TLS
  # :nodoc:
  #
  # Gives back to the kernel the stack pages a fiber touched below its
  # current frame. A TLS handshake reaches deep into the stack (key
  # exchange, signature, key schedule) and Crystal keeps a finished
  # fiber's stack, touched pages and all, in a pool for the next fiber
  # it starts, which is often the next connection's. Released here, those
  # pages stop counting against every idle connection; the next deep call
  # on that stack faults them in again, zeroed.
  #
  # Linux only, where `MADV_DONTNEED` frees the pages at once; elsewhere it
  # does nothing.
  module FiberStackPages
    PAGE_BYTESIZE = 4_096
    # Room kept below the caller's frame for the calls it makes next.
    KEPT_BELOW_FRAME_BYTESIZE = 2 * PAGE_BYTESIZE

    # Releases the current fiber's stack pages below the caller's frame,
    # keeping `KEPT_BELOW_FRAME_BYTESIZE` bytes of room. Returns the bytes
    # released (0 where nothing is done).
    def self.release_below_current_frame : Int64
      {% if flag?(:linux) && Fiber.has_constant?(:Stack) %}
        stack = Fiber.current.@stack
        lowest = stack.pointer.address
        return 0_i64 if lowest == 0
        frame_marker = 0
        frame = pointerof(frame_marker).address
        # The page under the lowest address may be the stack's guard page.
        start = lowest + PAGE_BYTESIZE
        finish = (frame - KEPT_BELOW_FRAME_BYTESIZE) & ~(PAGE_BYTESIZE.to_u64 - 1)
        return 0_i64 unless start < finish && finish <= stack.bottom.address
        bytesize = finish - start
        return 0_i64 unless LibC.madvise(Pointer(Void).new(start), bytesize, LibC::MADV_DONTNEED) == 0
        bytesize.to_i64
      {% else %}
        0_i64
      {% end %}
    end
  end
end
