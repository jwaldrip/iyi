# Crystal: integer arithmetic and Array indexing are checked; &+ and &* wrap explicitly; Pointer indexing is unchecked.

{% if flag?(:use_struct) %}
  struct Point
    @x : UInt64
    @y : UInt64

    def initialize(@x : UInt64, @y : UInt64)
    end

    def sum : UInt64
      @x &+ @y
    end
  end
{% else %}
  class Point
    @x : UInt64
    @y : UInt64

    def initialize(@x : UInt64, @y : UInt64)
    end

    def sum : UInt64
      @x &+ @y
    end
  end
{% end %}

def run(count : UInt64) : UInt64
  total = 0_u64
  index = 0_u64
  while index < count
    point = Point.new(index, index &+ 1_u64)
    total = total ^ (point.sum &* 0x9E3779B97F4A7C15_u64)
    nil
    index = index &+ 1_u64
  end
  total
end


puts "result=#{run(40_000_000_u64)}"
