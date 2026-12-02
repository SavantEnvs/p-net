/*
 * Fuzzing port for p-net — see fuzz_port.h.
 *
 * State kept across fuzz inputs, on purpose: nothing the stack can see. fp_reset() frees every
 * osal object and frame buffer the previous input created, zeroes the fake clock, the socket table,
 * the datagram queue and the file source, and fp_start() re-runs pnet_init_only(), which memsets
 * the pnet_t first. The stack keeps no globals of its own (all state lives in pnet_t).
 *
 * osal: no threads are started (the background worker that would write files to flash never
 * runs), mutexes are no-ops, events are plain flag words, time is a fake clock advanced only by
 * fp_run(). That makes every input's execution a pure function of its bytes.
 */
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "osal.h"
#include "osal_sys.h" /* the Linux osal object layouts */
#include "pnal.h"
#include "pnet_api.h"
#include "pf_includes.h"

#include "fuzz_port.h"

void pnal_buf_free_all (void);

#define FP_TICK_US 1000

/* ---------------------------------------------------------------- tracked allocations */

typedef struct fp_alloc
{
   struct fp_alloc * next;
} fp_alloc_t;

static fp_alloc_t * fp_allocs;

static void * fp_tracked_alloc (size_t size)
{
   fp_alloc_t * a = calloc (1, sizeof (fp_alloc_t) + size);
   if (a == NULL)
      return NULL;
   a->next = fp_allocs;
   fp_allocs = a;
   return a + 1;
}

static void fp_tracked_free_all (void)
{
   while (fp_allocs != NULL)
   {
      fp_alloc_t * a = fp_allocs;
      fp_allocs = a->next;
      free (a);
   }
}

/* ---------------------------------------------------------------- port state */

static pnet_t fp_pnet;
static pnet_cfg_t fp_cfg;
static uint32_t fp_now_us;
static bool fp_app_ready_pending;
static uint32_t fp_app_ready_arep;

typedef struct
{
   pnal_eth_callback_t * cb;
   void * arg;
   pnal_eth_handle_t * handle;
} fp_netif_t;

static fp_netif_t fp_netifs[4];
static unsigned fp_netif_count;
static uint8_t fp_handle_storage[4];

typedef struct
{
   bool open;
   pnal_ipport_t port;
   const uint8_t * rx;
   size_t rx_len;
   uint16_t rx_src_port;
} fp_socket_t;

static fp_socket_t fp_sockets[FP_MAX_SOCKETS]; /* socket id = index + 1 */
static unsigned fp_socket_count;

static const uint8_t * fp_files;
static size_t fp_files_len;
static size_t fp_files_pos;

static unsigned fp_eth_sent;
static unsigned fp_udp_sent;
static uint8_t fp_eth_last[1600];
static size_t fp_eth_last_len;

/* ---------------------------------------------------------------- osal */

void * os_malloc (size_t size)
{
   return fp_tracked_alloc (size);
}

void os_free (void * ptr)
{
   (void)ptr; /* released by fp_reset() */
}

void os_usleep (uint32_t us)
{
   fp_now_us += us;
}

uint32_t os_get_current_time_us (void)
{
   return fp_now_us;
}

os_tick_t os_tick_current (void)
{
   return fp_now_us;
}

os_tick_t os_tick_from_us (uint32_t us)
{
   return us;
}

void os_tick_sleep (os_tick_t tick)
{
   fp_now_us += (uint32_t)tick;
}

os_thread_t * os_thread_create (
   const char * name,
   uint32_t priority,
   size_t stacksize,
   void (*entry) (void * arg),
   void * arg)
{
   (void)name;
   (void)priority;
   (void)stacksize;
   (void)entry;
   (void)arg;
   return fp_tracked_alloc (sizeof (os_thread_t));
}

os_mutex_t * os_mutex_create (void)
{
   return fp_tracked_alloc (sizeof (os_mutex_t));
}

void os_mutex_lock (os_mutex_t * mutex)
{
   (void)mutex;
}

void os_mutex_unlock (os_mutex_t * mutex)
{
   (void)mutex;
}

void os_mutex_destroy (os_mutex_t * mutex)
{
   (void)mutex;
}

os_event_t * os_event_create (void)
{
   return fp_tracked_alloc (sizeof (os_event_t));
}

bool os_event_wait (os_event_t * event, uint32_t mask, uint32_t * value, uint32_t time)
{
   (void)time;
   *value = event->flags & mask;
   return *value == 0; /* true = timed out */
}

void os_event_set (os_event_t * event, uint32_t value)
{
   event->flags |= value;
}

void os_event_clr (os_event_t * event, uint32_t value)
{
   event->flags &= ~value;
}

void os_event_destroy (os_event_t * event)
{
   (void)event;
}

static void fp_log (uint8_t type, const char * fmt, ...)
{
   (void)type;
   (void)fmt;
}

os_log_t os_log = fp_log;

/* ---------------------------------------------------------------- pnal: Ethernet */

pnal_eth_handle_t * pnal_eth_init (
   const char * if_name,
   pnal_ethertype_t receive_type,
   const pnal_cfg_t * pnal_cfg,
   pnal_eth_callback_t * callback,
   void * arg)
{
   (void)if_name;
   (void)receive_type;
   (void)pnal_cfg;
   if (fp_netif_count >= 4)
      return NULL;
   fp_netifs[fp_netif_count].cb = callback;
   fp_netifs[fp_netif_count].arg = arg;
   fp_netifs[fp_netif_count].handle =
      (pnal_eth_handle_t *)&fp_handle_storage[fp_netif_count];
   return fp_netifs[fp_netif_count++].handle;
}

int pnal_eth_send (pnal_eth_handle_t * handle, pnal_buf_t * buf)
{
   (void)handle;
   size_t len = pnal_buf_get_size (buf);
   fp_eth_sent++;
   fp_eth_last_len = len < sizeof (fp_eth_last) ? len : sizeof (fp_eth_last);
   pnal_buf_read (buf, 0, fp_eth_last, fp_eth_last_len);
   return (int)len;
}

int pnal_eth_get_status (const char * interface_name, pnal_eth_status_t * status)
{
   (void)interface_name;
   memset (status, 0, sizeof (*status));
   status->is_autonegotiation_supported = true;
   status->is_autonegotiation_enabled = true;
   status->operational_mau_type = PNAL_ETH_MAU_COPPER_100BaseTX_FULL_DUPLEX;
   status->running = true;
   return 0;
}

int pnal_get_interface_index (const char * interface_name)
{
   (void)interface_name;
   return 2;
}

int pnal_get_port_statistics (const char * interface_name, pnal_port_stats_t * port_stats)
{
   (void)interface_name;
   memset (port_stats, 0, sizeof (*port_stats));
   return 0;
}

int pnal_get_macaddress (const char * interface_name, pnal_ethaddr_t * p_mac)
{
   static const uint8_t mac[6] = {0x12, 0x34, 0x00, 0x78, 0x90, 0xab};
   (void)interface_name;
   memcpy (p_mac->addr, mac, sizeof (mac));
   return 0;
}

uint32_t pnal_get_system_uptime_10ms (void)
{
   return fp_now_us / 10000;
}

int pnal_set_ip_suite (
   const char * interface_name,
   const pnal_ipaddr_t * p_ipaddr,
   const pnal_ipaddr_t * p_netmask,
   const pnal_ipaddr_t * p_gw,
   const char * hostname,
   bool permanent)
{
   (void)interface_name;
   (void)p_ipaddr;
   (void)p_netmask;
   (void)p_gw;
   (void)hostname;
   (void)permanent;
   return 0;
}

void pnal_get_md5_digest (
   const uint8_t * input,
   size_t input_size,
   uint8_t output[PNAL_MD5_DIGEST_SIZE])
{
   /* Deterministic stand-in (FNV-1a spread over 16 bytes); only uniqueness matters here. */
   uint64_t h = 1469598103934665603ULL;
   for (size_t i = 0; i < input_size; i++)
   {
      h ^= input[i];
      h *= 1099511628211ULL;
   }
   for (int i = 0; i < PNAL_MD5_DIGEST_SIZE; i++)
   {
      output[i] = (uint8_t)(h >> ((i % 8) * 8));
      if (i == 7)
         h *= 1099511628211ULL;
   }
}

/* ---------------------------------------------------------------- pnal: MRP */

int pnal_mrp_init (pnet_t * net, const pnal_cfg_t * pnal_cfg)
{
   (void)net;
   (void)pnal_cfg;
   return 0;
}

int pnal_mrp_config (bool enable, pnal_mrp_cfg_t * cfg)
{
   (void)enable;
   (void)cfg;
   return 0;
}

int pnal_mrp_status (void)
{
   return 0;
}

/* ---------------------------------------------------------------- pnal: UDP */

pnal_socket_t pnal_udp_open (pnal_ipaddr_t addr, pnal_ipport_t port)
{
   (void)addr;
   for (unsigned i = 0; i < FP_MAX_SOCKETS; i++)
   {
      if (!fp_sockets[i].open)
      {
         memset (&fp_sockets[i], 0, sizeof (fp_sockets[i]));
         fp_sockets[i].open = true;
         fp_sockets[i].port = port;
         if (i + 1 > fp_socket_count)
            fp_socket_count = i + 1;
         return (pnal_socket_t)(i + 1);
      }
   }
   return -1;
}

int pnal_udp_sendto (
   pnal_socket_t id,
   pnal_ipaddr_t dst_addr,
   pnal_ipport_t dst_port,
   const uint8_t * data,
   int size)
{
   (void)id;
   (void)dst_addr;
   (void)dst_port;
   (void)data;
   fp_udp_sent++;
   return size;
}

int pnal_udp_recvfrom (
   pnal_socket_t id,
   pnal_ipaddr_t * src_addr,
   pnal_ipport_t * src_port,
   uint8_t * data,
   int size)
{
   if (id < 1 || id > FP_MAX_SOCKETS)
      return 0;
   fp_socket_t * s = &fp_sockets[id - 1];
   if (!s->open || s->rx == NULL)
      return 0;
   /* Like recvfrom(2): a datagram larger than the buffer is truncated. */
   size_t n = s->rx_len < (size_t)size ? s->rx_len : (size_t)size;
   memcpy (data, s->rx, n);
   s->rx = NULL;
   *src_addr = PNAL_MAKEU32 (192, 168, 1, 100);
   *src_port = s->rx_src_port;
   return (int)n;
}

void pnal_udp_close (pnal_socket_t id)
{
   if (id >= 1 && id <= FP_MAX_SOCKETS)
      fp_sockets[id - 1].open = false;
}

/* ---------------------------------------------------------------- pnal: files */

int pnal_load_file (
   const char * fullpath,
   void * object_1,
   size_t size_1,
   void * object_2,
   size_t size_2)
{
   (void)fullpath;
   if (fp_files == NULL || fp_files_pos + 2 > fp_files_len)
      return -1; /* no such file */
   size_t len = fp_files[fp_files_pos] | (fp_files[fp_files_pos + 1] << 8);
   fp_files_pos += 2;
   if (len > fp_files_len - fp_files_pos)
      len = fp_files_len - fp_files_pos;
   const uint8_t * p = fp_files + fp_files_pos;
   fp_files_pos += len;
   /* Same result as fread()ing both objects from a file of len bytes. */
   size_t n1 = len < size_1 ? len : size_1;
   if (object_1 != NULL && n1 > 0)
      memcpy (object_1, p, n1);
   size_t n2 = len - n1 < size_2 ? len - n1 : size_2;
   if (object_2 != NULL && n2 > 0)
      memcpy (object_2, p + n1, n2);
   return (n1 == size_1 && n2 == size_2) ? 0 : -1;
}

int pnal_save_file (
   const char * fullpath,
   const void * object_1,
   size_t size_1,
   const void * object_2,
   size_t size_2)
{
   (void)fullpath;
   (void)object_1;
   (void)size_1;
   (void)object_2;
   (void)size_2;
   return 0; /* nothing is persisted: inputs stay independent */
}

void pnal_clear_file (const char * fullpath)
{
   (void)fullpath;
}

/* ---------------------------------------------------------------- application */

static int app_state_ind (pnet_t * net, void * arg, uint32_t arep, pnet_event_values_t state)
{
   (void)net;
   (void)arg;
   if (state == PNET_EVENT_PRMEND)
   {
      fp_app_ready_pending = true;
      fp_app_ready_arep = arep;
   }
   return 0;
}

static int app_ar_ind (pnet_t * net, void * arg, uint32_t arep, pnet_result_t * p_result)
{
   (void)net;
   (void)arg;
   (void)arep;
   (void)p_result;
   return 0;
}

static int app_dcontrol_ind (
   pnet_t * net,
   void * arg,
   uint32_t arep,
   pnet_control_command_t control_command,
   pnet_result_t * p_result)
{
   (void)net;
   (void)arg;
   (void)arep;
   (void)control_command;
   (void)p_result;
   return 0;
}

static uint8_t app_record[64];

static int app_read_ind (
   pnet_t * net,
   void * arg,
   uint32_t arep,
   uint32_t api,
   uint16_t slot,
   uint16_t subslot,
   uint16_t idx,
   uint16_t sequence_number,
   uint8_t ** pp_read_data,
   uint16_t * p_read_length,
   pnet_result_t * p_result)
{
   (void)net;
   (void)arg;
   (void)arep;
   (void)api;
   (void)slot;
   (void)subslot;
   (void)idx;
   (void)sequence_number;
   (void)p_result;
   *pp_read_data = app_record;
   if (*p_read_length > sizeof (app_record))
      *p_read_length = sizeof (app_record);
   return 0;
}

static int app_write_ind (
   pnet_t * net,
   void * arg,
   uint32_t arep,
   uint32_t api,
   uint16_t slot,
   uint16_t subslot,
   uint16_t idx,
   bool prm_flag,
   uint16_t sequence_number,
   uint16_t write_length,
   const uint8_t * p_write_data,
   pnet_result_t * p_result)
{
   (void)net;
   (void)arg;
   (void)arep;
   (void)api;
   (void)slot;
   (void)subslot;
   (void)idx;
   (void)prm_flag;
   (void)sequence_number;
   (void)p_result;
   if (write_length > 0)
   {
      size_t n = write_length < sizeof (app_record) ? write_length : sizeof (app_record);
      memcpy (app_record, p_write_data, n);
   }
   return 0;
}

static int app_exp_module_ind (
   pnet_t * net,
   void * arg,
   uint32_t api,
   uint16_t slot,
   uint32_t module_ident)
{
   (void)arg;
   /* Plug whatever the controller expects, so connects get past the module check. */
   (void)pnet_pull_module (net, api, slot);
   return pnet_plug_module (net, api, slot, module_ident);
}

static int app_exp_submodule_ind (
   pnet_t * net,
   void * arg,
   uint32_t api,
   uint16_t slot,
   uint16_t subslot,
   uint32_t module_ident,
   uint32_t submodule_ident,
   const pnet_data_cfg_t * p_exp_data)
{
   (void)arg;
   (void)pnet_pull_submodule (net, api, slot, subslot);
   return pnet_plug_submodule (
      net,
      api,
      slot,
      subslot,
      module_ident,
      submodule_ident,
      p_exp_data->data_dir,
      p_exp_data->insize,
      p_exp_data->outsize,
      0);
}

static int app_new_data_status_ind (
   pnet_t * net,
   void * arg,
   uint32_t arep,
   uint32_t crep,
   uint8_t changes,
   uint8_t data_status)
{
   (void)net;
   (void)arg;
   (void)arep;
   (void)crep;
   (void)changes;
   (void)data_status;
   return 0;
}

static int app_alarm_ind (
   pnet_t * net,
   void * arg,
   uint32_t arep,
   const pnet_alarm_argument_t * p_alarm_argument,
   uint16_t data_len,
   uint16_t data_usi,
   const uint8_t * p_data)
{
   (void)arg;
   (void)data_len;
   (void)data_usi;
   (void)p_data;
   pnet_pnio_status_t status = {0};
   return pnet_alarm_send_ack (net, arep, p_alarm_argument, &status);
}

static int app_signal_led_ind (pnet_t * net, void * arg, bool led_state)
{
   (void)net;
   (void)arg;
   (void)led_state;
   return 0;
}

static void fp_cfg_init (void)
{
   memset (&fp_cfg, 0, sizeof (fp_cfg));
   fp_cfg.tick_us = FP_TICK_US;
   fp_cfg.state_cb = app_state_ind;
   fp_cfg.connect_cb = app_ar_ind;
   fp_cfg.release_cb = app_ar_ind;
   fp_cfg.dcontrol_cb = app_dcontrol_ind;
   fp_cfg.ccontrol_cb = app_ar_ind;
   fp_cfg.read_cb = app_read_ind;
   fp_cfg.write_cb = app_write_ind;
   fp_cfg.exp_module_cb = app_exp_module_ind;
   fp_cfg.exp_submodule_cb = app_exp_submodule_ind;
   fp_cfg.new_data_status_cb = app_new_data_status_ind;
   fp_cfg.alarm_ind_cb = app_alarm_ind;
   fp_cfg.signal_led_cb = app_signal_led_ind;

   fp_cfg.device_id.vendor_id_hi = 0xfe;
   fp_cfg.device_id.vendor_id_lo = 0xed;
   fp_cfg.device_id.device_id_hi = 0xbe;
   fp_cfg.device_id.device_id_lo = 0xef;
   fp_cfg.oem_device_id = fp_cfg.device_id;
   strcpy (fp_cfg.station_name, "fuzz-device");
   strcpy (fp_cfg.product_info.name, "p-net fuzz device");
   strcpy (fp_cfg.product_info.order_id, "<orderid>           ");
   strcpy (fp_cfg.product_info.serial_number, "<serial nbr>    ");
   fp_cfg.product_info.hw_revision = 1;
   fp_cfg.product_info.sw_revision.prefix = 'V';

   fp_cfg.min_device_interval = 32; /* 1 ms */
   fp_cfg.send_hello = true;
   fp_cfg.num_physical_ports = PNET_MAX_PHYSICAL_PORTS;
   fp_cfg.use_qualified_diagnosis = true;
   fp_cfg.if_cfg.main_netif_name = "eth0";
   for (int i = 0; i < PNET_MAX_PHYSICAL_PORTS; i++)
   {
      fp_cfg.if_cfg.physical_ports[i].netif_name = "eth0";
      fp_cfg.if_cfg.physical_ports[i].default_mau_type =
         PNAL_ETH_MAU_COPPER_100BaseTX_FULL_DUPLEX;
   }
   fp_cfg.if_cfg.ip_cfg.ip_addr = (pnet_cfg_ip_addr_t){192, 168, 1, 171};
   fp_cfg.if_cfg.ip_cfg.ip_mask = (pnet_cfg_ip_addr_t){255, 255, 255, 0};
   fp_cfg.if_cfg.ip_cfg.ip_gateway = (pnet_cfg_ip_addr_t){192, 168, 1, 1};
   strcpy (fp_cfg.file_directory, "/nonexistent");
}

/* ---------------------------------------------------------------- driver */

void fp_reset (void)
{
   pnal_buf_free_all();
   fp_tracked_free_all();
   fp_now_us = 0;
   fp_app_ready_pending = false;
   fp_netif_count = 0;
   memset (fp_netifs, 0, sizeof (fp_netifs));
   memset (fp_sockets, 0, sizeof (fp_sockets));
   fp_socket_count = 0;
   fp_files = NULL;
   fp_files_len = fp_files_pos = 0;
   fp_eth_sent = fp_udp_sent = 0;
   fp_eth_last_len = 0;
   memset (app_record, 0, sizeof (app_record));
}

pnet_t * fp_net (void)
{
   return &fp_pnet;
}

int fp_start (void)
{
   fp_cfg_init();
   if (pnet_init_only (&fp_pnet, &fp_cfg) != 0)
      return -1;

   /* What every IO-device application does next: plug the DAP and its submodules. */
   pnet_t * net = &fp_pnet;
   pnet_plug_module (net, 0, PNET_SLOT_DAP_IDENT, PNET_MOD_DAP_IDENT);
   pnet_plug_submodule (
      net, 0, PNET_SLOT_DAP_IDENT, PNET_SUBSLOT_DAP_IDENT, PNET_MOD_DAP_IDENT,
      PNET_SUBMOD_DAP_IDENT, PNET_DIR_NO_IO, 0, 0, 0);
   pnet_plug_submodule (
      net, 0, PNET_SLOT_DAP_IDENT, PNET_SUBSLOT_DAP_INTERFACE_1_IDENT, PNET_MOD_DAP_IDENT,
      PNET_SUBMOD_DAP_INTERFACE_1_IDENT, PNET_DIR_NO_IO, 0, 0, 0);
   pnet_plug_submodule (
      net, 0, PNET_SLOT_DAP_IDENT, PNET_SUBSLOT_DAP_INTERFACE_1_PORT_1_IDENT, PNET_MOD_DAP_IDENT,
      PNET_SUBMOD_DAP_INTERFACE_1_PORT_1_IDENT, PNET_DIR_NO_IO, 0, 0, 0);
   return 0;
}

void fp_eth_deliver (const uint8_t * data, size_t len)
{
   if (fp_netif_count == 0 || len == 0 || len > pnal_buf_max_size)
      return;
   pnal_buf_t * p = pnal_buf_alloc ((uint16_t)len);
   if (p == NULL)
      return;
   pnal_buf_write (p, 0, data, len);
   /* The last interface registered is the physical port (LLDP/MRP are per port). */
   fp_netif_t * nif = &fp_netifs[fp_netif_count - 1];
   if (nif->cb (nif->handle, nif->arg, p) == 0)
      pnal_buf_free (p); /* not consumed by the stack: the port frees it */
}

void fp_udp_queue (unsigned sock_index, uint16_t src_port, const uint8_t * data, size_t len)
{
   unsigned open_ix[FP_MAX_SOCKETS];
   unsigned n = 0;
   for (unsigned i = 0; i < fp_socket_count; i++)
      if (fp_sockets[i].open)
         open_ix[n++] = i;
   if (n == 0)
      return;
   fp_socket_t * s = &fp_sockets[open_ix[sock_index % n]];
   s->rx = data;
   s->rx_len = len;
   s->rx_src_port = src_port;
}

void fp_run (uint32_t us)
{
   uint32_t ticks = us / FP_TICK_US;
   if (ticks == 0)
      ticks = 1;
   for (uint32_t t = 0; t < ticks; t++)
   {
      pnet_handle_periodic (&fp_pnet);
      if (fp_app_ready_pending)
      {
         fp_app_ready_pending = false;
         (void)pnet_application_ready (&fp_pnet, fp_app_ready_arep);
      }
      fp_now_us += FP_TICK_US;
   }
   /* A datagram nobody polled must not outlive its input buffer. */
   for (unsigned i = 0; i < fp_socket_count; i++)
      fp_sockets[i].rx = NULL;
}

void fp_jump (uint32_t us)
{
   fp_now_us += us;
}

void fp_files_set (const uint8_t * data, size_t len)
{
   fp_files = data;
   fp_files_len = len;
   fp_files_pos = 0;
}

unsigned fp_eth_sent_count (void)
{
   return fp_eth_sent;
}

unsigned fp_udp_sent_count (void)
{
   return fp_udp_sent;
}

const uint8_t * fp_eth_last_sent (size_t * len)
{
   *len = fp_eth_last_len;
   return fp_eth_last;
}
