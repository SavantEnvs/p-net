/*
 * fuzz_eth: one raw Ethernet frame into p-net's receive path.
 *
 * Entry: the callback the stack registered with pnal_eth_init() (pf_eth_recv), exactly as a port's
 * receive thread calls it. That dispatches on VLAN tags / EtherType / FrameID to DCP
 * (identify/get/set/hello, pf_dcp.c), LLDP (pf_lldp.c), MRP (pf_mrp.c) and PTCP (pf_ptcp.c).
 * Afterwards the stack runs 50 ms of periodic ticks so delayed DCP responses, LLDP timeouts and
 * scheduled work triggered by the frame execute too. Input: the frame from the destination MAC on,
 * without FCS. The stack is re-initialised for every input (fuzz_port.c).
 */
#include <stdint.h>
#include <stdlib.h>

#include "fuzz_port.h"

int LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
   fp_reset();
   if (fp_start() != 0)
      abort(); /* fixed configuration: init cannot legitimately fail */
   fp_eth_deliver (data, size);
   fp_run (50 * 1000);
   return 0;
}
