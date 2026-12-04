/* ipcmd.h - safe execution of external network configuration tools.
 *
 * NoFRP never invokes a shell: commands are always passed as an argv vector,
 * so configuration values can never be interpreted as shell syntax.  The
 * external tools used (ip, nft, ethtool) are declared runtime dependencies.
 */
#ifndef NOFRP_IPCMD_H
#define NOFRP_IPCMD_H

#include <stdbool.h>
#include <stddef.h>

/* Run argv[0] (looked up in PATH) with the given arguments.
 * dry_run: print the command instead of executing it.
 * quiet:   do not log the command at info level.
 * Returns the exit status (0..255) or -1 if the program could not be run. */
int cmd_run(char *const argv[], bool dry_run, bool quiet);

/* Convenience: cmd_runv(false, "ip", "link", "set", name, "up", NULL). */
int cmd_runv(bool dry_run, const char *prog, ...);

/* Same but logs at debug level unless it fails. */
int cmd_run_quiet(bool dry_run, const char *prog, ...);

/* Expected-failure helper: no logging, child stderr discarded. */
int cmd_run_silent(bool dry_run, const char *prog, ...);

bool cmd_available(const char *prog);

/* Run a command and capture stdout (used by self checks).  Returns 0 on
 * success, -1 on failure.  Output is NUL terminated and trimmed. */
int cmd_capture(const char *prog, char *const argv[], char *out, size_t cap);

#endif
