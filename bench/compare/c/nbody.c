// C signed overflow and indexing are unchecked, unlike iyi.
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
int main(void) {
 const double pi=3.141592653589793, solar=4.0*pi*pi, days=365.24;
 double *x=malloc(5*sizeof(double)), *y=malloc(5*sizeof(double)), *z=malloc(5*sizeof(double)), *vx=malloc(5*sizeof(double)), *vy=malloc(5*sizeof(double)), *vz=malloc(5*sizeof(double)), *m=malloc(5*sizeof(double));
 if(!x||!y||!z||!vx||!vy||!vz||!m)abort();
 double xs[]={0.0,4.84143144246472090e+00,8.34336671824457987e+00,1.28943695621391310e+01,1.53796971148509165e+01};
 double ys[]={0.0,-1.16032004402742839e+00,4.12479856412430479e+00,-1.51111514016986312e+01,-2.59193146099879641e+01};
 double zs[]={0.0,-1.03622044471123109e-01,-4.03523417114321381e-01,-2.23307578892655734e-01,1.79258772950371181e-01};
 double vxs[]={0.0,1.66007664274403694e-03*days,-2.76742510726862411e-03*days,2.96460137564761618e-03*days,2.68067772490389322e-03*days};
 double vys[]={0.0,7.69901118419740425e-03*days,4.99852801234917238e-03*days,2.37847173959480950e-03*days,1.62824170038242295e-03*days};
 double vzs[]={0.0,-6.90460016972063023e-05*days,2.30417297573763929e-05*days,-2.96589568540237556e-05*days,-9.51592254519715870e-05*days};
 double ms[]={solar,9.54791938424326609e-04*solar,2.85885980666130812e-04*solar,4.36624404335156298e-05*solar,5.15138902046611451e-05*solar};
 double px=0,py=0,pz=0;for(int i=0;i<5;i++){x[i]=xs[i];y[i]=ys[i];z[i]=zs[i];vx[i]=vxs[i];vy[i]=vys[i];vz[i]=vzs[i];m[i]=ms[i];px+=vx[i]*m[i];py+=vy[i]*m[i];pz+=vz[i]*m[i];}vx[0]=-px/solar;vy[0]=-py/solar;vz[0]=-pz/solar;
 for(int step=0;step<2000000;step++){for(int i=0;i<5;i++)for(int j=i+1;j<5;j++){double dx=x[i]-x[j],dy=y[i]-y[j],dz=z[i]-z[j],d2=dx*dx+dy*dy+dz*dz,mag=0.01/(d2*sqrt(d2));vx[i]-=dx*m[j]*mag;vy[i]-=dy*m[j]*mag;vz[i]-=dz*m[j]*mag;vx[j]+=dx*m[i]*mag;vy[j]+=dy*m[i]*mag;vz[j]+=dz*m[i]*mag;}for(int i=0;i<5;i++){x[i]+=0.01*vx[i];y[i]+=0.01*vy[i];z[i]+=0.01*vz[i];}}
 double e=0;for(int i=0;i<5;i++){e+=0.5*m[i]*(vx[i]*vx[i]+vy[i]*vy[i]+vz[i]*vz[i]);for(int j=i+1;j<5;j++){double dx=x[i]-x[j],dy=y[i]-y[j],dz=z[i]-z[j];e-=m[i]*m[j]/sqrt(dx*dx+dy*dy+dz*dz);}}
 printf("result=%.17g\n",e);free(x);free(y);free(z);free(vx);free(vy);free(vz);free(m);
}
