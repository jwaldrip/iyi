// Compile with -C overflow-checks=yes; indexing is checked. Keys use object identity.
use std::collections::HashMap;
struct Node { _value:i32 }
fn main(){let seed=std::env::args().count() as i32;let mut keys=Vec::new();let mut missing=Vec::new();let mut table=HashMap::new();for i in 0..200_000 {let node=Box::new(Node{_value:i+seed});table.insert((&*node) as *const Node,i);keys.push(node);}for i in 0..50_000 {missing.push(Box::new(Node{_value:i+seed}));}let mut sum=0_i64;for _ in 0..240 {for n in &keys {sum+=i64::from(table[&((&**n) as *const Node)]);}for n in &missing {if table.contains_key(&((&**n) as *const Node)) {sum+=1;}}}println!("result={sum}");}
