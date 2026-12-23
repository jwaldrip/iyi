# Compile with --overflowChecks:on --boundChecks:on.
import std/math
let pi=3.141592653589793
let solar=4.0*pi*pi
let days=365.24
var x = @[0.0,4.84143144246472090e+00,8.34336671824457987e+00,1.28943695621391310e+01,1.53796971148509165e+01]
var y = @[0.0,-1.16032004402742839e+00,4.12479856412430479e+00,-1.51111514016986312e+01,-2.59193146099879641e+01]
var z = @[0.0,-1.03622044471123109e-01,-4.03523417114321381e-01,-2.23307578892655734e-01,1.79258772950371181e-01]
var vx = @[0.0,1.66007664274403694e-03*days,-2.76742510726862411e-03*days,2.96460137564761618e-03*days,2.68067772490389322e-03*days]
var vy = @[0.0,7.69901118419740425e-03*days,4.99852801234917238e-03*days,2.37847173959480950e-03*days,1.62824170038242295e-03*days]
var vz = @[0.0,-6.90460016972063023e-05*days,2.30417297573763929e-05*days,-2.96589568540237556e-05*days,-9.51592254519715870e-05*days]
let mass = @[solar,9.54791938424326609e-04*solar,2.85885980666130812e-04*solar,4.36624404335156298e-05*solar,5.15138902046611451e-05*solar]
var px=0.0
var py=0.0
var pz=0.0
for i in 0..<5:
  px += vx[i]*mass[i]
  py += vy[i]*mass[i]
  pz += vz[i]*mass[i]
vx[0]=0.0-px/solar
vy[0]=0.0-py/solar
vz[0]=0.0-pz/solar
for step in 0..<2_000_000:
  for i in 0..<5:
    for j in i+1..<5:
      let dx=x[i]-x[j]
      let dy=y[i]-y[j]
      let dz=z[i]-z[j]
      let d2=dx*dx+dy*dy+dz*dz
      let mag=0.01/(d2*sqrt(d2))
      vx[i] -= dx*mass[j]*mag
      vy[i] -= dy*mass[j]*mag
      vz[i] -= dz*mass[j]*mag
      vx[j] += dx*mass[i]*mag
      vy[j] += dy*mass[i]*mag
      vz[j] += dz*mass[i]*mag
  for i in 0..<5:
    x[i] += 0.01*vx[i]
    y[i] += 0.01*vy[i]
    z[i] += 0.01*vz[i]
var energy=0.0
for i in 0..<5:
  energy += 0.5*mass[i]*(vx[i]*vx[i]+vy[i]*vy[i]+vz[i]*vz[i])
  for j in i+1..<5:
    let dx=x[i]-x[j]
    let dy=y[i]-y[j]
    let dz=z[i]-z[j]
    energy -= mass[i]*mass[j]/sqrt(dx*dx+dy*dy+dz*dz)
echo "result=",energy
