// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
struct Point {x:u64,y:u64}
impl Point {fn sum(&self)->u64{self.x.wrapping_add(self.y)}}
fn main(){let mut total=0_u64;for i in 0_u64..40_000_000 {let point=Box::new(Point{x:i,y:i.wrapping_add(1)});total ^= point.sum().wrapping_mul(0x9E3779B97F4A7C15);}println!("result={total}");}
