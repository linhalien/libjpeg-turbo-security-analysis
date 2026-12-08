#ifndef BMC_COMPAT_H
#define BMC_COMPAT_H

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#ifdef __ESBMC__
  #define BMC_ASSUME(cond) __ESBMC_assume(cond)
  #define BMC_ASSERT(cond) __ESBMC_assert((cond), #cond)
#else
  #define BMC_ASSUME(cond) __CPROVER_assume(cond)
  #define BMC_ASSERT(cond) __CPROVER_assert((cond), #cond)
#endif

unsigned int nondet_uint(void);
int nondet_int(void);
unsigned char nondet_uchar(void);

#endif /* BMC_COMPAT_H */
