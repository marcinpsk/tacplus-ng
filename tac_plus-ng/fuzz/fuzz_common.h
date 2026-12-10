#ifndef __FUZZ_COMMON_H__
#define __FUZZ_COMMON_H__

#include "headers.h"

// Reads cfg as the daemon reads its configuration file and returns the default realm. Once, at start.
tac_realm *fuzz_init(const char *cfg);

// The configured host of address, as accept_control_common() finds it for a connection.
tac_host *fuzz_host(tac_realm *r, char *address);

// While on, exit() is a crash: the daemon worker would stop.
void fuzz_run(int on);

#endif
