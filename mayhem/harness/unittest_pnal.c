/*
 * Unit-test build only: the one port function upstream's suite (built with -DUNIT_TEST) still calls
 * by its real name (pf_scheduler.c debug output). Forward it to the suite's own mock.
 */
#include <stdint.h>

uint32_t mock_pnal_get_system_uptime_10ms (void);

uint32_t pnal_get_system_uptime_10ms (void)
{
   return mock_pnal_get_system_uptime_10ms();
}
