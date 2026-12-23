// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
struct Node { left: Option<Box<Node>>, right: Option<Box<Node>> }
impl Node { fn make(depth:i32)->Box<Self>{if depth==0 {Box::new(Self{left:None,right:None})} else {Box::new(Self{left:Some(Self::make(depth-1)),right:Some(Self::make(depth-1))})}} fn check(&self)->i32 {match (&self.left,&self.right) {(Some(l),Some(r))=>1+l.check()+r.check(),_=>1}} }
fn main(){let mut total=i64::from(Node::make(17).check());let long=Node::make(16);for depth in (4..=16).step_by(2){for _ in 0..(1 << (16-depth+4)){total+=i64::from(Node::make(depth).check());}}total+=i64::from(long.check());println!("result={total}");}
