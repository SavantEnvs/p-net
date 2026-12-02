/*
 * fuzz_rpc: one UDP datagram into p-net's DCE/RPC server.
 *
 * Entry: pnal_udp_recvfrom() returning the datagram while pnet_handle_periodic() polls the RPC
 * sockets (poll_rpc_socket -> pf_cmrpc_dce_packet): DCE/RPC header and fragment handling
 * (pf_cmrpc.c), the endpoint mapper (pf_cmrpc_epm.c), and on implicit or connect requests the
 * block reader (pf_block_reader.c), connect checks (pf_cmdev.c) and record read/write
 * (pf_cmrdr.c / pf_cmwrr.c). Input: byte 0 picks the receiving socket (0 = 0x8894 RPC/EPM,
 * 1 = 0xc003 PNIO), the rest is the UDP payload. The stack is re-initialised for every input.
 */
#include <stdint.h>
#include <stdlib.h>

#include "fuzz_port.h"

int LLVMFuzzerTestOneInput (const uint8_t * data, size_t size)
{
   if (size < 1)
      return -1;
   fp_reset();
   if (fp_start() != 0)
      abort();
   fp_udp_queue (data[0], 0xc002, data + 1, size - 1);
   fp_run (20 * 1000);
   return 0;
}
