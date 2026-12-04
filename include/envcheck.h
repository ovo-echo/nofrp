/* envcheck.h - runtime environment checks for --check-env */
#ifndef NOFRP_ENVCHECK_H
#define NOFRP_ENVCHECK_H

#include "client.h"
#include "server.h"

int server_check_env(const struct server_opts *o);
int client_check_env(const struct client_opts *o);

#endif
