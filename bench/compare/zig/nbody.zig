// ReleaseSafe and Debug check overflow and bounds.
const std=@import("std");
extern "c" fn printf([*:0]const u8, ...) c_int;
pub fn main() !void {const a=std.heap.c_allocator;const pi:f64=3.141592653589793;const solar=4.0*pi*pi;const days:f64=365.24;
const x=try a.dupe(f64,&[_]f64{0.0,4.84143144246472090e+00,8.34336671824457987e+00,1.28943695621391310e+01,1.53796971148509165e+01});defer a.free(x);
const y=try a.dupe(f64,&[_]f64{0.0,-1.16032004402742839e+00,4.12479856412430479e+00,-1.51111514016986312e+01,-2.59193146099879641e+01});defer a.free(y);
const z=try a.dupe(f64,&[_]f64{0.0,-1.03622044471123109e-01,-4.03523417114321381e-01,-2.23307578892655734e-01,1.79258772950371181e-01});defer a.free(z);
const vx=try a.dupe(f64,&[_]f64{0.0,1.66007664274403694e-03*days,-2.76742510726862411e-03*days,2.96460137564761618e-03*days,2.68067772490389322e-03*days});defer a.free(vx);
const vy=try a.dupe(f64,&[_]f64{0.0,7.69901118419740425e-03*days,4.99852801234917238e-03*days,2.37847173959480950e-03*days,1.62824170038242295e-03*days});defer a.free(vy);
const vz=try a.dupe(f64,&[_]f64{0.0,-6.90460016972063023e-05*days,2.30417297573763929e-05*days,-2.96589568540237556e-05*days,-9.51592254519715870e-05*days});defer a.free(vz);
const m=try a.dupe(f64,&[_]f64{solar,9.54791938424326609e-04*solar,2.85885980666130812e-04*solar,4.36624404335156298e-05*solar,5.15138902046611451e-05*solar});defer a.free(m);
var px:f64=0;var py:f64=0;var pz:f64=0;for(0..5)|i|{px+=vx[i]*m[i];py+=vy[i]*m[i];pz+=vz[i]*m[i];}vx[0]=0.0-px/solar;vy[0]=0.0-py/solar;vz[0]=0.0-pz/solar;
for(0..2_000_000)|_|{for(0..5)|i|{for(i+1..5)|j|{const dx=x[i]-x[j];const dy=y[i]-y[j];const dz=z[i]-z[j];const d2=dx*dx+dy*dy+dz*dz;const mag=0.01/(d2*@sqrt(d2));vx[i]-=dx*m[j]*mag;vy[i]-=dy*m[j]*mag;vz[i]-=dz*m[j]*mag;vx[j]+=dx*m[i]*mag;vy[j]+=dy*m[i]*mag;vz[j]+=dz*m[i]*mag;}}for(0..5)|i|{x[i]+=0.01*vx[i];y[i]+=0.01*vy[i];z[i]+=0.01*vz[i];}}
var e:f64=0;for(0..5)|i|{e+=0.5*m[i]*(vx[i]*vx[i]+vy[i]*vy[i]+vz[i]*vz[i]);for(i+1..5)|j|{const dx=x[i]-x[j];const dy=y[i]-y[j];const dz=z[i]-z[j];e-=m[i]*m[j]/@sqrt(dx*dx+dy*dy+dz*dz);}}_=printf("result=%.17g\n",e);}
