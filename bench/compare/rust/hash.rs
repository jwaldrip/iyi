// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
use std::collections::HashMap;
fn main(){let mut counts=HashMap::new();for i in 0_i32..3_000_000 {counts.insert(i,i);}let mut sum=0_i64;for i in 0_i32..3_000_000 {sum+=i64::from(counts[&i]);}println!("result={sum}");}
