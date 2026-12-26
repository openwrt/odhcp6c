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
 * The part of odhcp6c that stays root with privilege separation. It runs the
 * state script on behalf of the worker, whose requests must not be trusted, and
 * passes signals on to it.
 */

#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

#include "odhcp6c.h"
#include "privsep.h"

#define DIGITS "0123456789"
/* All that is needed for numbers, addresses, base-16 and key=value lists */
#define PLAIN DIGITS "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ .,:/=-"

static const char *const actions[] = {
	"started", "bound", "informed", "updated", "ra-updated", "rebound",
	"unbound", "stopped",
};

/* The variables set by script_build_env(), except for OPTION_<num> */
static const struct {
	const char *name;
	bool text;	/* names or an URI, passed on as received */
} variables[] = {
	{ "SERVER", false },
	{ "RDNSS", false },
	{ "SNTP_IP", false },
	{ "NTP_IP", false },
	{ "NTP_FQDN", true },
	{ "SIP_IP", false },
	{ "DOMAINS", true },
	{ "SIP_DOMAIN", true },
	{ "AFTR", true },
	{ "MAPE", false },
	{ "MAPT", false },
	{ "LW4O6", false },
	{ CAPT_PORT_URI_STR, true },
	{ "PREFIXES", false },
	{ "ADDRESSES", false },
	{ "RA_ADDRESSES", false },
	{ "RA_ROUTES", false },
	{ "RA_DNS", false },
	{ "RA_DOMAINS", true },
	{ "RA_HOPLIMIT", false },
	{ "RA_MTU", false },
	{ "RA_REACHABLE", false },
	{ "RA_RETRANSMIT", false },
	{ "PASSTHRU", false },
};

static bool action_allowed(const char *action)
{
	for (size_t i = 0; i < ARRAY_SIZE(actions); i++)
		if (!strcmp(actions[i], action))
			return true;

	return false;
}

static bool variable_allowed(const char *env)
{
	const char *value = strchr(env, '=');
	if (!value)
		return false;

	size_t name_len = value++ - env;
	bool plain = !value[strspn(value, PLAIN)];

	if (name_len > 7 && !strncmp(env, "OPTION_", 7))
		return plain && strspn(&env[7], DIGITS) == name_len - 7;

	for (size_t i = 0; i < ARRAY_SIZE(variables); i++)
		if (strlen(variables[i].name) == name_len &&
		    !strncmp(variables[i].name, env, name_len))
			return plain || variables[i].text;

	return false;
}

static bool request_valid(const struct privsep_req *req, size_t len)
{
	if (len < offsetof(struct privsep_req, env) || len > sizeof(*req) ||
	    !memchr(req->action, 0, sizeof(req->action)) ||
	    !action_allowed(req->action))
		return false;

	const char *end = (const char *)req + len;
	if (end > req->env && end[-1])
		return false;

	for (const char *env = req->env; env < end; env += strlen(env) + 1)
		if (!variable_allowed(env))
			return false;

	return true;
}

int privsep_monitor(int fd, pid_t worker, const sigset_t *mask)
{
	static struct privsep_req req;
	struct pollfd fds[] = {
		{ .fd = fd, .events = POLLIN },
		{ .fd = signalfd(-1, mask, SFD_CLOEXEC), .events = POLLIN },
	};
	int status = 0, ready;

	if (fds[1].fd < 0) {
		error("privsep: signalfd failed: %s", strerror(errno));
		return 1;
	}

	/* Once the worker is gone, only handle what it has already sent */
	do {
		ready = poll(fds, ARRAY_SIZE(fds), worker ? -1 : 0);
		if (ready < 0)
			continue;

		struct signalfd_siginfo si;
		if ((fds[1].revents & POLLIN) && read(fds[1].fd, &si, sizeof(si)) == sizeof(si)) {
			if (si.ssi_signo == SIGCHLD) {
				pid_t pid;
				int st;

				while ((pid = waitpid(-1, &st, WNOHANG)) > 0) {
					if (pid == worker) {
						status = st;
						worker = 0;
					} else {
						script_reaped(pid);
					}
				}
			} else if (worker) {
				kill(worker, si.ssi_signo);
			}
		}

		if (fds[0].revents) {
			ssize_t len = recv(fd, &req, sizeof(req), MSG_DONTWAIT | MSG_TRUNC);
			if (len <= 0)
				break;

			if (request_valid(&req, len))
				script_run(req.action, req.delay, req.resume, req.env,
						len - offsetof(struct privsep_req, env));
			else
				error("privsep: rejected an invalid request of the worker");
		}
	} while (worker || ready > 0);

	/* The channel is only closed when the worker exits, so this does not cut
	 * short a regular exit nor change its status. */
	if (worker) {
		kill(worker, SIGKILL);
		waitpid(worker, &status, 0);
	}

	if (WIFSIGNALED(status)) {
		error("privsep: worker killed by signal %d (%s)",
				WTERMSIG(status), strsignal(WTERMSIG(status)));
		return 1;
	}

	return WEXITSTATUS(status);
}
