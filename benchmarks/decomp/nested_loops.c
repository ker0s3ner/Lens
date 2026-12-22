#include <stdint.h>
__attribute__((noinline,used)) uint32_t nested_loop(uint32_t n, uint32_t m, uint32_t stop) {
 uint32_t s=0;
 for(uint32_t i=0;i<n;i++) {
   for(uint32_t j=0;j<m;j++) {
     if(i+j==stop) break;
     if((j&1)==0) continue;
     s+=i+j;
   }
   if(s>stop*3) break;
 }
 return s;
}
int main(void){return nested_loop(3,4,2);}
