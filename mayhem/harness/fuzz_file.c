/*
 * fuzz_file: the persisted settings p-net reads back at start-up.
 *
 * Entry: pnal_load_file(), called by pnet_init() (pf_file_load in pf_file.c) for the stored IP
 * suite and station name (pf_cmina.c), I&M data (pf_fspm.c), port/peer-check settings
 * (pf_pdport.c), MRP configuration and diagnosis. Each load consumes the next record of the input,
 * [len:2 little-endian][len bytes] = that file's contents (PNET magic + version header, then the
 * object); once the input is exhausted, further files do not exist. Then the stack runs 20 ms of
 * ticks. The stack is re-initialised for every input.
 */
#include <stdint.h>
#include <stdlib.h>

#include "fuzz_port.h"

int LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
   fp_reset();
   fp_files_set (data, size);
   if (fp_start() != 0)
      return 0; /* a rejected settings file may legitimately fail start-up */
   fp_run (20 * 1000);
   return 0;
}
