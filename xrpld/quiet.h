/* quiet.h: included before every library source. The library prints the
   reason for each refused proof to stdout; a validator does not. */
#include <stdio.h>
#define printf(...) ((void)0)
