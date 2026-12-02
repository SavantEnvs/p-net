/*
 * fuzz_session: a sequence of packets and clock ticks into one p-net instance.
 *
 * Code after a connect (RPC fragment reassembly and sessions, record read/write, DControl /
 * CControl / release, alarm RTA frames and cyclic CPM frames, whose FrameID handlers are only
 * registered once an AR exists) is unreachable with single packets. This harness feeds records
 * through the same two port entry points as fuzz_eth and fuzz_rpc:
 *
 *   [type:1][len:2 little-endian][len bytes]
 *     type % 4 == 0  UDP datagram to the RPC/EPM socket (0x8894)
 *     type % 4 == 1  raw Ethernet frame to the receive callback
 *     type % 4 == 2  advance the clock by the first two bytes (LE) modulo 4096 milliseconds, in
 *                    eight steps with one stack tick each (timeouts, retransmissions, watchdogs)
 *     type % 4 == 3  UDP datagram to the socket the record's first byte selects
 *
 * Every datagram/frame record is followed by one stack tick. The application connects to anything
 * the controller expects (fuzz_port.c). The stack is re-initialised for every input.
 */
#include <stdint.h>
#include <stdlib.h>

#include "fuzz_port.h"

int LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
   size_t pos = 0;
   fp_reset();
   if (fp_start() != 0)
      abort();
   while (pos + 3 <= size)
   {
      uint8_t type = data[pos];
      size_t len = data[pos + 1] | (data[pos + 2] << 8);
      pos += 3;
      if (len > size - pos)
         len = size - pos;
      const uint8_t * rec = data + pos;
      pos += len;
      switch (type % 4)
      {
      case 0:
         fp_udp_queue (0, 0xc002, rec, len);
         fp_run (1000);
         break;
      case 1:
         fp_eth_deliver (rec, len);
         fp_run (1000);
         break;
      case 2:
      {
         uint32_t ms = len >= 2 ? (uint32_t)(rec[0] | (rec[1] << 8)) % 4096 : 1;
         for (int step = 0; step < 8; step++)
         {
            fp_jump (ms * 1000 / 8);
            fp_run (1000);
         }
         break;
      }
      default:
         if (len >= 1)
         {
            fp_udp_queue (rec[0], 0xc002, rec + 1, len - 1);
            fp_run (1000);
         }
         break;
      }
   }
   return 0;
}
