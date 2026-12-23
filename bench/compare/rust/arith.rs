// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
fn main(){let mut sum=0_i64;for i in 0_i32..300_000_000 {sum+=(i%7) as i64;}println!("result={sum}");}
