// Compile with -C overflow-checks=yes; indexing is checked, and explicit wrapping is intentional.
fn main(){let seed=std::env::args().count() as i32;let mut sum=0_i64;for i in 0..10_000_000 {let mut a=Vec::with_capacity(8);for j in 0..6 {a.push((i+j+seed)&255);}for &v in &a {sum+=v as i64;}}println!("result={sum}");}
