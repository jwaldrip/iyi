# Compile with --overflowChecks:on --boundChecks:on; unsigned arithmetic wraps.
type
  Base = ref object of RootObj
  D0 = ref object of Base
  D1 = ref object of Base
  D2 = ref object of Base
  D3 = ref object of Base
  D4 = ref object of Base
  D5 = ref object of Base
  D6 = ref object of Base
  D7 = ref object of Base
  D8 = ref object of Base
  D9 = ref object of Base
  D10 = ref object of Base
  D11 = ref object of Base
  D12 = ref object of Base
  D13 = ref object of Base
  D14 = ref object of Base
  D15 = ref object of Base
  D16 = ref object of Base
  D17 = ref object of Base
  D18 = ref object of Base
  D19 = ref object of Base
  D20 = ref object of Base
  D21 = ref object of Base
  D22 = ref object of Base
  D23 = ref object of Base
method value(x:Base):int32 {.base.} = 0
method value(x:D0):int32 = 0
method value(x:D1):int32 = 1
method value(x:D2):int32 = 2
method value(x:D3):int32 = 3
method value(x:D4):int32 = 4
method value(x:D5):int32 = 5
method value(x:D6):int32 = 6
method value(x:D7):int32 = 7
method value(x:D8):int32 = 8
method value(x:D9):int32 = 9
method value(x:D10):int32 = 10
method value(x:D11):int32 = 11
method value(x:D12):int32 = 12
method value(x:D13):int32 = 13
method value(x:D14):int32 = 14
method value(x:D15):int32 = 15
method value(x:D16):int32 = 16
method value(x:D17):int32 = 17
method value(x:D18):int32 = 18
method value(x:D19):int32 = 19
method value(x:D20):int32 = 20
method value(x:D21):int32 = 21
method value(x:D22):int32 = 22
method value(x:D23):int32 = 23
proc make(k:uint64):Base =
  case k
  of 0: D0()
  of 1: D1()
  of 2: D2()
  of 3: D3()
  of 4: D4()
  of 5: D5()
  of 6: D6()
  of 7: D7()
  of 8: D8()
  of 9: D9()
  of 10: D10()
  of 11: D11()
  of 12: D12()
  of 13: D13()
  of 14: D14()
  of 15: D15()
  of 16: D16()
  of 17: D17()
  of 18: D18()
  of 19: D19()
  of 20: D20()
  of 21: D21()
  of 22: D22()
  else: D23()
import std/os
var state=uint64(paramCount()+1)
var entries:seq[Base] = @[]
for i in 0..<4096:
  state=(state*1664525'u64+1013904223'u64) and 0xFFFFFFFF'u64
  entries.add make((state shr 16) mod 24)
var sum:int64=0
for pass in 0..<90_000:
  for entry in entries: sum += int64(entry.value())
echo "result=",sum
