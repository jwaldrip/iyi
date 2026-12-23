// Go: integer arithmetic wraps, slice indexing is bounds checked; specified unsigned arithmetic wraps.
package main
import ("fmt"; "math")
func energy(x,y,z,vx,vy,vz,mass []float64) float64 {e:=0.0;for i:=0;i<5;i++ {e+=0.5*mass[i]*(vx[i]*vx[i]+vy[i]*vy[i]+vz[i]*vz[i]);for j:=i+1;j<5;j++ {dx,dy,dz:=x[i]-x[j],y[i]-y[j],z[i]-z[j];e-=mass[i]*mass[j]/math.Sqrt(dx*dx+dy*dy+dz*dz)}};return e}
func advance(x,y,z,vx,vy,vz,mass []float64,dt float64) {for i:=0;i<5;i++ {for j:=i+1;j<5;j++ {dx,dy,dz:=x[i]-x[j],y[i]-y[j],z[i]-z[j];d2:=dx*dx+dy*dy+dz*dz;mag:=dt/(d2*math.Sqrt(d2));vx[i]-=dx*mass[j]*mag;vy[i]-=dy*mass[j]*mag;vz[i]-=dz*mass[j]*mag;vx[j]+=dx*mass[i]*mag;vy[j]+=dy*mass[i]*mag;vz[j]+=dz*mass[i]*mag}};for i:=0;i<5;i++ {x[i]+=dt*vx[i];y[i]+=dt*vy[i];z[i]+=dt*vz[i]}}
func run() float64 {pi:=3.141592653589793;solar:=4.0*pi*pi;days:=365.24
x:=[]float64{0.0,4.84143144246472090e+00,8.34336671824457987e+00,1.28943695621391310e+01,1.53796971148509165e+01}
y:=[]float64{0.0,-1.16032004402742839e+00,4.12479856412430479e+00,-1.51111514016986312e+01,-2.59193146099879641e+01}
z:=[]float64{0.0,-1.03622044471123109e-01,-4.03523417114321381e-01,-2.23307578892655734e-01,1.79258772950371181e-01}
vx:=[]float64{0.0,1.66007664274403694e-03*days,-2.76742510726862411e-03*days,2.96460137564761618e-03*days,2.68067772490389322e-03*days}
vy:=[]float64{0.0,7.69901118419740425e-03*days,4.99852801234917238e-03*days,2.37847173959480950e-03*days,1.62824170038242295e-03*days}
vz:=[]float64{0.0,-6.90460016972063023e-05*days,2.30417297573763929e-05*days,-2.96589568540237556e-05*days,-9.51592254519715870e-05*days}
mass:=[]float64{solar,9.54791938424326609e-04*solar,2.85885980666130812e-04*solar,4.36624404335156298e-05*solar,5.15138902046611451e-05*solar}
px,py,pz:=0.0,0.0,0.0;for i:=0;i<5;i++ {px+=vx[i]*mass[i];py+=vy[i]*mass[i];pz+=vz[i]*mass[i]};vx[0]=-px/solar;vy[0]=-py/solar;vz[0]=-pz/solar;for step:=0;step<2_000_000;step++ {advance(x,y,z,vx,vy,vz,mass,0.01)};return energy(x,y,z,vx,vy,vz,mass)}
func main(){fmt.Printf("result=%v\n",run())}
