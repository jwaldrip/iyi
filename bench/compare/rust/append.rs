// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
fn main(){let mut a=Vec::new();for i in 0_i32..64_000_000 {a.push(i);}let mut sum=0_i64;for &x in &a {sum+=x as i64;}println!("result={sum}");}
