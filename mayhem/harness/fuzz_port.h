/*
 * Fuzzing port for p-net: a deterministic, single-threaded implementation of the port layer
 * (include/pnal.h) and of the osal calls the stack makes, plus a minimal IO-device application.
 * The public p-net tree ships neither, so the harnesses bring this one. Untrusted data enters the
 * stack exactly where a real port hands it over: the Ethernet receive callback the stack registers
 * with pnal_eth_init(), the datagrams pnal_udp_recvfrom() returns while pnet_handle_periodic()
 * polls the RPC sockets, and the bytes pnal_load_file() returns while pnet_init() reads its
 * persisted settings.
 */
#ifndef FUZZ_PORT_H
#define FUZZ_PORT_H

#include <stddef.h>
#include <stdint.h>

#include "pnet_api.h"

#define FP_MAX_SOCKETS 8

/* Free everything the previous input left behind and reset the fake clock and all port state. */
void fp_reset (void);

/* pnet_init_only() on the harness' pnet_t with a fixed device configuration. 0 on success. */
int fp_start (void);

pnet_t * fp_net (void);

/* Deliver one raw Ethernet frame (destination MAC first, no FCS) to the stack's receive
 * callback, the way a port's receive thread does. */
void fp_eth_deliver (const uint8_t * data, size_t len);

/* Queue one UDP datagram on the socket with this index (in open order: 0 = RPC/EPM port 0x8894,
 * 1 = PNIO port 0xc003, then sockets the stack opens for its sessions). Index taken modulo the
 * number of open sockets. Delivered on the next pnet_handle_periodic(). */
void fp_udp_queue (unsigned sock_index, uint16_t src_port, const uint8_t * data, size_t len);

/* Advance the fake clock by us microseconds, in stack ticks, running pnet_handle_periodic()
 * each tick (and pnet_application_ready() when the stack asked for it). */
void fp_run (uint32_t us);

/* Advance the fake clock without ticking the stack. */
void fp_jump (uint32_t us);

/* Persisted-file source for pnal_load_file(): each load consumes the next record
 * [len:2 little-endian][len bytes]. NULL = no files exist. */
void fp_files_set (const uint8_t * data, size_t len);

/* What the stack sent (for debugging a harness). */
unsigned fp_eth_sent_count (void);
unsigned fp_udp_sent_count (void);
const uint8_t * fp_eth_last_sent (size_t * len);

#endif
