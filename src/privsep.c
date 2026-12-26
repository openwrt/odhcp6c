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

/*
 * Privilege separation: odhcp6c forks into a monitor, which stays root and only
 * runs the state script (privsep_monitor.c), and a worker, which does everything
 * else and drops its privileges once its sockets are open.
 */

#include <cap-ng.h>
#include <errno.h>
#include <pwd.h>
#include <signal.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <unistd.h>

#include "odhcp6c.h"
#include "privsep.h"

static int channel = -1;
static pid_t monitor_pid;
static uid_t worker_uid;
static gid_t worker_gid;

static struct privsep_req req;
static size_t req_env_len;
static bool req_overflow;

static int privsep_lookup_user(const char *user)
{
	struct passwd *pw = getpwnam(user ? user : ODHCP6C_USER);

	if (!pw && !user) {
		warn("privsep: no user '%s', falling back to 'nobody'", ODHCP6C_USER);
		pw = getpwnam("nobody");
	}

	if (!pw) {
		error("privsep: unknown user '%s'", user ? user : "nobody");
		return -1;
	}

	if (pw->pw_uid == 0 || pw->pw_gid == 0) {
		error("privsep: refusing to run the worker as root");
		return -1;
	}

	worker_uid = pw->pw_uid;
	worker_gid = pw->pw_gid;

	return 0;
}

int privsep_start(const char *user)
{
	sigset_t mask, omask;
	int sp[2];

	if (privsep_lookup_user(user))
		return -1;

	if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sp)) {
		error("privsep: socketpair failed: %s", strerror(errno));
		return -1;
	}

	/* The monitor keeps these blocked and reads them from a signalfd, so a
	 * signal sent to it at any point from here on reaches the worker. */
	sigemptyset(&mask);
	sigaddset(&mask, SIGCHLD);
	sigaddset(&mask, SIGHUP);
	sigaddset(&mask, SIGINT);
	sigaddset(&mask, SIGTERM);
	sigaddset(&mask, SIGUSR1);
	sigaddset(&mask, SIGUSR2);
	sigprocmask(SIG_BLOCK, &mask, &omask);

	monitor_pid = getpid();

	pid_t worker = fork();
	if (worker < 0) {
		error("privsep: fork failed: %s", strerror(errno));
		return -1;
	}

	if (worker > 0) {
		close(sp[1]);
		exit(privsep_monitor(sp[0], worker, &mask));
	}

	sigprocmask(SIG_SETMASK, &omask, NULL);
	prctl(PR_SET_NAME, "odhcp6c-worker");
	close(sp[0]);
	channel = sp[1];

	return 0;
}

int privsep_drop(void)
{
	const struct rlimit no_core = {0, 0};

	/* Needed to set up the DHCPv6 socket again after a reset */
	capng_clear(CAPNG_SELECT_BOTH);
	capng_updatev(CAPNG_ADD, CAPNG_EFFECTIVE | CAPNG_PERMITTED,
			CAP_NET_BIND_SERVICE, CAP_NET_RAW, -1);

	int ret = capng_change_id(worker_uid, worker_gid,
			CAPNG_DROP_SUPP_GRP | CAPNG_CLEAR_BOUNDING);
	if (ret) {
		error("privsep: failed to drop privileges (%d)", ret);
		return -1;
	}

	/* The change of credentials resets the dumpable flag and the parent death
	 * signal, so these have to come after it. The former also keeps other
	 * processes of the same user from attaching to the worker. */
	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
	    prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) ||
	    setrlimit(RLIMIT_CORE, &no_core) ||
	    prctl(PR_SET_PDEATHSIG, SIGTERM, 0, 0, 0)) {
		error("privsep: failed to confine the worker: %s", strerror(errno));
		return -1;
	}

	if (getppid() != monitor_pid) {
		error("privsep: the monitor is gone");
		return -1;
	}

	notice("privsep: worker running as uid=%u gid=%u",
			(unsigned)worker_uid, (unsigned)worker_gid);

#ifdef WITH_SECCOMP
	return privsep_seccomp();
#else
	return 0;
#endif /* WITH_SECCOMP */
}

bool privsep_active(void)
{
	return channel >= 0;
}

void privsep_request_begin(const char *action, int delay, bool resume)
{
	req.delay = delay;
	req.resume = resume;
	strncpy(req.action, action, sizeof(req.action) - 1);
	req_env_len = 0;
	req_overflow = false;
}

void privsep_request_env(const char *env)
{
	size_t len = strlen(env) + 1;

	if (len > sizeof(req.env) - req_env_len) {
		req_overflow = true;
		return;
	}

	memcpy(&req.env[req_env_len], env, len);
	req_env_len += len;
}

void privsep_request_send(void)
{
	/* Leaving out a variable would tell the script that it has been removed */
	if (req_overflow)
		error("privsep: not running the script for '%s': too much data", req.action);
	else if (send(channel, &req, offsetof(struct privsep_req, env) + req_env_len,
			MSG_NOSIGNAL) < 0)
		error("privsep: failed to send '%s' to the monitor: %s",
				req.action, strerror(errno));
}
