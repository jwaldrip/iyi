# Crystal: integer arithmetic and Array indexing are checked; &+ and &* wrap explicitly; Pointer indexing is unchecked.

class Node
  @left : Node?
  @right : Node?

  def initialize(@left : Node?, @right : Node?)
  end

  def check : Int32
    left = @left
    right = @right
    return 1 if left.is_a?(Nil) || right.is_a?(Nil)
    1 + left.check + right.check
  end

end

def make(depth : Int32) : Node
  return Node.new(nil, nil) if depth == 0
  Node.new(make(depth - 1), make(depth - 1))
end

def drop(tree : Node) : Nil
  nil
end

def checked(depth : Int32) : Int64
  tree = make(depth)
  sum = tree.check.to_i64
  drop(tree)
  sum
end

def run : Int64
  max_depth = 16
  total = checked(max_depth + 1)
  long_lived = make(max_depth)
  depth = 4
  while depth <= max_depth
    iterations = 1.unsafe_shl(max_depth - depth + 4)
    i = 0
    while i < iterations
      total = total + checked(depth)
      i = i + 1
    end
    depth = depth + 2
  end
  total + long_lived.check.to_i64
end


puts "result=#{run}"
