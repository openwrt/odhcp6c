/**
 * This program is free software; you can redistribute it and/or modify
 * it under the terms of the GNU General Public License v2 as published by
 * the Free Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 */

#ifndef _PRIVSEP_H_
#define _PRIVSEP_H_

#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <sys/types.h>

/*
 * Request to run the state script, sent by the unprivileged worker to the
 * monitor as a single SOCK_SEQPACKET datagram. The variables are NUL-terminated
 * "NAME=value" strings. Neither the script nor the interface is part of it.
 */
struct privsep_req {
	int32_t delay;
	uint8_t resume;
	char action[15];
	char env[65536];
};

#ifdef WITH_LIBCAP_NG

/* Fork the worker. Returns 0 in the worker, -1 on error; the monitor does not
 * return but exits with the status of the worker. */
int privsep_start(const char *user);

/* Drop the privileges of the worker, once it has opened its sockets. */
int privsep_drop(void);

/* True in the worker. */
bool privsep_active(void);

void privsep_request_begin(const char *action, int delay, bool resume);
void privsep_request_env(const char *env);
void privsep_request_send(void);

int privsep_monitor(int fd, pid_t worker, const sigset_t *mask);

/* Limit the system calls of the worker */
int privsep_seccomp(void);

#else /* WITH_LIBCAP_NG */

static inline bool privsep_active(void) { return false; }
static inline void privsep_request_begin(const char *action, int delay, bool resume) {}
static inline void privsep_request_env(const char *env) {}
static inline void privsep_request_send(void) {}

#endif /* WITH_LIBCAP_NG */

#endif /* _PRIVSEP_H_ */
