#include "RizinBridge.h"
#include <rz_core.h>
#include <rz_util.h>
// RZ_VERSION comes in transitively via rz_userconf.h (included by rz_core.h).

#include <stdlib.h>
#include <string.h>
#include <pthread.h>

// Rizin's core is not safe for concurrent commands, so serialize every call.
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

static char *dupstr(const char *s) {
	if (!s) {
		return NULL;
	}
	size_t n = strlen(s) + 1;
	char *out = malloc(n);
	if (out) {
		memcpy(out, s, n);
	}
	return out;
}

void sr_free(char *p) {
	free(p);
}

void *sr_new(void) {
	pthread_mutex_lock(&g_lock);
	RzCore *core = rz_core_new();
	pthread_mutex_unlock(&g_lock);
	return core;
}

char *sr_open(void *core_, const char *path, const char *data_prefix) {
	if (!core_ || !path) {
		return dupstr("no core or path");
	}
	RzCore *core = (RzCore *)core_;
	pthread_mutex_lock(&g_lock);

	// Point rizin at bundled data files when we have them, and keep output
	// plain (no ANSI colour) so the UI can parse/show it cleanly.
	if (data_prefix && *data_prefix) {
		char *e = rz_str_newf("e dir.prefix=%s", data_prefix);
		if (e) {
			rz_core_cmd0(core, e);
			free(e);
		}
	}
	rz_core_cmd0(core, "e scr.color=0");
	rz_core_cmd0(core, "e scr.interactive=false");
	rz_core_cmd0(core, "e scr.utf8=false");
	rz_core_cmd0(core, "e asm.lines=false");

	bool ok = rz_core_file_open_load(core, path, 0, RZ_PERM_R, false);
	pthread_mutex_unlock(&g_lock);
	if (!ok) {
		char *msg = rz_str_newf("couldn't open or parse %s", path);
		char *out = dupstr(msg ? msg : "open failed");
		rz_mem_free(msg);
		return out;
	}
	return NULL;
}

char *sr_cmd(void *core_, const char *cmd) {
	if (!core_) {
		return NULL;
	}
	if (!cmd) {
		return dupstr("");
	}
	RzCore *core = (RzCore *)core_;
	pthread_mutex_lock(&g_lock);
	char *res = rz_core_cmd_str(core, cmd);
	pthread_mutex_unlock(&g_lock);
	// rz_core_cmd_str uses rizin's allocator; copy to a plain malloc buffer so
	// the Swift side can free it with sr_free regardless.
	char *out = dupstr(res ? res : "");
	rz_mem_free(res);
	return out;
}

void sr_close(void *core_) {
	if (!core_) {
		return;
	}
	pthread_mutex_lock(&g_lock);
	rz_core_free((RzCore *)core_);
	pthread_mutex_unlock(&g_lock);
}

char *sr_version(void) {
#ifdef RZ_VERSION
	return dupstr(RZ_VERSION);
#else
	return dupstr("rizin");
#endif
}
