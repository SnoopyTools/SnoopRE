#ifndef SNOOPRE_RIZIN_BRIDGE_H
#define SNOOPRE_RIZIN_BRIDGE_H

// Thin C bridge over Rizin's core. The Swift app drives everything through
// rizin commands (JSON variants), the same way Cutter does internally.
// All returned strings are malloc'd; free them with sr_free.

/// Create the core. Returns NULL on failure. One core at a time.
void *sr_new(void);

/// Open and load a file for analysis (read-only). Returns NULL on success,
/// or a malloc'd error string. data_prefix may be NULL; when set, rizin
/// looks there for its data files (types, magic, sigdb).
char *sr_open(void *core, const char *path, const char *data_prefix);

/// Run a rizin command and return its output (malloc'd, never NULL on success).
/// Returns NULL only if the core is NULL.
char *sr_cmd(void *core, const char *cmd);

void sr_free(char *p);
void sr_close(void *core);

/// Rizin version string (malloc'd).
char *sr_version(void);

#endif
