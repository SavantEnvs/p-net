/*
 * Frame-buffer part of the p-net port layer (include/pnal.h). The public p-net tree ships no
 * port, so the fuzz harnesses and the unit-test build share this one. Each buffer's payload is a
 * separate allocation of exactly the requested length, so ASan sees any access the stack makes
 * past the end of a frame (pnal.h: "@pre No attempt is made to read past end of frame buffer").
 */
#include <stdlib.h>
#include <string.h>

#include "pnal.h"

struct pnal_buf
{
   uint8_t * payload;
   size_t len;
   struct pnal_buf * prev; /* live-buffer list, so a harness can drop what one input left */
   struct pnal_buf * next;
};

static struct pnal_buf * live_bufs;

/* Free every buffer still allocated (frames the stack queued and never released). */
void pnal_buf_free_all (void)
{
   while (live_bufs != NULL)
   {
      struct pnal_buf * p = live_bufs;
      live_bufs = p->next;
      free (p->payload);
      free (p);
   }
}

/* Largest Ethernet frame without FCS, with one VLAN tag. */
const size_t pnal_buf_max_size = 1518;

pnal_buf_t * pnal_buf_alloc (uint16_t length)
{
   pnal_buf_t * p = malloc (sizeof (*p));
   if (p == NULL)
      return NULL;
   p->payload = malloc (length ? length : 1);
   if (p->payload == NULL)
   {
      free (p);
      return NULL;
   }
   memset (p->payload, 0, length);
   p->len = length;
   p->prev = NULL;
   p->next = live_bufs;
   if (live_bufs != NULL)
      live_bufs->prev = p;
   live_bufs = p;
   return p;
}

void pnal_buf_free (pnal_buf_t * p)
{
   if (p != NULL)
   {
      if (p->prev != NULL)
         p->prev->next = p->next;
      else
         live_bufs = p->next;
      if (p->next != NULL)
         p->next->prev = p->prev;
      free (p->payload);
      free (p);
   }
}

void pnal_buf_read (const pnal_buf_t * p, int offset, void * data, size_t size)
{
   memcpy (data, p->payload + offset, size);
}

void pnal_buf_write (pnal_buf_t * p, int offset, const void * data, size_t size)
{
   memcpy (p->payload + offset, data, size);
}

int pnal_buf_compare (const pnal_buf_t * p, int offset, const void * data, size_t size)
{
   return memcmp (p->payload + offset, data, size);
}

void pnal_buf_fill (pnal_buf_t * p, int offset, uint8_t value, size_t size)
{
   memset (p->payload + offset, value, size);
}

void pnal_buf_set_size (pnal_buf_t * p, size_t size)
{
   if (size <= p->len)
      p->len = size;
}

size_t pnal_buf_get_size (const pnal_buf_t * p)
{
   return p->len;
}

uint8_t pnal_buf_header (pnal_buf_t * p, int16_t header_size_increment)
{
   (void)p;
   (void)header_size_increment;
   return 1; /* not supported: this port never reserves header room */
}
