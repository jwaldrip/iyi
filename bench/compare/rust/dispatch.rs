// Compile with -C overflow-checks=yes; indexing is checked, and the generator explicitly wraps.
trait Value { fn value(&self)->i32; }
struct D0; impl Value for D0 { fn value(&self)->i32 { 0 } }
struct D1; impl Value for D1 { fn value(&self)->i32 { 1 } }
struct D2; impl Value for D2 { fn value(&self)->i32 { 2 } }
struct D3; impl Value for D3 { fn value(&self)->i32 { 3 } }
struct D4; impl Value for D4 { fn value(&self)->i32 { 4 } }
struct D5; impl Value for D5 { fn value(&self)->i32 { 5 } }
struct D6; impl Value for D6 { fn value(&self)->i32 { 6 } }
struct D7; impl Value for D7 { fn value(&self)->i32 { 7 } }
struct D8; impl Value for D8 { fn value(&self)->i32 { 8 } }
struct D9; impl Value for D9 { fn value(&self)->i32 { 9 } }
struct D10; impl Value for D10 { fn value(&self)->i32 { 10 } }
struct D11; impl Value for D11 { fn value(&self)->i32 { 11 } }
struct D12; impl Value for D12 { fn value(&self)->i32 { 12 } }
struct D13; impl Value for D13 { fn value(&self)->i32 { 13 } }
struct D14; impl Value for D14 { fn value(&self)->i32 { 14 } }
struct D15; impl Value for D15 { fn value(&self)->i32 { 15 } }
struct D16; impl Value for D16 { fn value(&self)->i32 { 16 } }
struct D17; impl Value for D17 { fn value(&self)->i32 { 17 } }
struct D18; impl Value for D18 { fn value(&self)->i32 { 18 } }
struct D19; impl Value for D19 { fn value(&self)->i32 { 19 } }
struct D20; impl Value for D20 { fn value(&self)->i32 { 20 } }
struct D21; impl Value for D21 { fn value(&self)->i32 { 21 } }
struct D22; impl Value for D22 { fn value(&self)->i32 { 22 } }
struct D23; impl Value for D23 { fn value(&self)->i32 { 23 } }
fn make(k:u64)->Box<dyn Value>{match k {0=>Box::new(D0),1=>Box::new(D1),2=>Box::new(D2),3=>Box::new(D3),4=>Box::new(D4),5=>Box::new(D5),6=>Box::new(D6),7=>Box::new(D7),8=>Box::new(D8),9=>Box::new(D9),10=>Box::new(D10),11=>Box::new(D11),12=>Box::new(D12),13=>Box::new(D13),14=>Box::new(D14),15=>Box::new(D15),16=>Box::new(D16),17=>Box::new(D17),18=>Box::new(D18),19=>Box::new(D19),20=>Box::new(D20),21=>Box::new(D21),22=>Box::new(D22),_=>Box::new(D23)}}
fn main(){let mut state=std::env::args().count() as u64;let mut entries=Vec::new();for _ in 0..4096 {state=state.wrapping_mul(1664525).wrapping_add(1013904223)&0xffff_ffff;entries.push(make((state>>16)%24));}let mut sum=0_i64;for _ in 0..90_000 {for x in &entries {sum+=i64::from(x.value());}}println!("result={sum}");}
