// SPDX-License-Identifier: AGPL-3.0-or-later
/*
 * Test fixture: a Windows game, to run under Wine. Wine starts Linux
 * programs as well as Windows ones, so a game under Wine can fetch its
 * report by running the Linux "lac", which is what this one does. When the
 * report is in the file it names, it prints
 *
 *   fetched
 *
 * and waits until it is killed, so that its process can be looked at.
 *
 * usage: wingame.exe <lac> <nonce> <report-file>
 *
 * Both paths are Windows paths, such as Z:\usr\local\bin\lac. It does not
 * register; it is meant to be started through "lac run".
 *
 * Wine gives the Windows side no handle to a Linux process it starts:
 * CreateProcess succeeds and returns none. So this cannot wait for lac to
 * exit, and waits for the report's last line, lacd's signature, instead.
 */
#include <stdio.h>
#include <string.h>
#include <windows.h>

// As LAC_REPLY_MAX in lac_client.h.
#define REPLY_MAX 65536

static char report[REPLY_MAX + 1];

// True once the file holds a whole report, one that ends with the
// signature line.
static int complete(const char *path)
{
	HANDLE file;
	DWORD size = 0;
	BOOL was_read;
	const char *last;

	file = CreateFileA(path, GENERIC_READ,
			   FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
			   OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
	if (file == INVALID_HANDLE_VALUE)
		return 0;
	was_read = ReadFile(file, report, REPLY_MAX, &size, NULL);
	CloseHandle(file);
	if (!was_read || size == 0 || report[size - 1] != '\n')
		return 0;
	report[size - 1] = 0;
	last = strrchr(report, '\n');
	last = last ? last + 1 : report;
	return strncmp(last, "{\"type\":\"signature\"", 19) == 0;
}

int main(int argc, char **argv)
{
	SECURITY_ATTRIBUTES inheritable = { sizeof(inheritable), NULL, TRUE };
	STARTUPINFOA startup = { .cb = sizeof(startup) };
	PROCESS_INFORMATION process = { 0 };
	char command[256];
	HANDLE out;
	int i;

	if (argc != 4) {
		fprintf(stderr, "usage: wingame.exe <lac> <nonce> <report-file>\n");
		return 2;
	}
	snprintf(command, sizeof(command), "lac report 0 %s", argv[2]);

	// lac's standard output, which Wine hands to it as a Linux file.
	out = CreateFileA(argv[3], GENERIC_WRITE, FILE_SHARE_READ, &inheritable,
			  CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
	if (out == INVALID_HANDLE_VALUE) {
		fprintf(stderr, "wingame: cannot create %s (error %lu)\n", argv[3],
			GetLastError());
		return 1;
	}
	startup.dwFlags = STARTF_USESTDHANDLES;
	startup.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
	startup.hStdOutput = out;
	startup.hStdError = GetStdHandle(STD_ERROR_HANDLE);
	if (!CreateProcessA(argv[1], command, NULL, NULL, TRUE, 0, NULL, NULL, &startup,
			    &process)) {
		fprintf(stderr, "wingame: cannot run %s (error %lu)\n", argv[1],
			GetLastError());
		return 1;
	}
	CloseHandle(out);
	if (process.hProcess)
		CloseHandle(process.hProcess);
	if (process.hThread)
		CloseHandle(process.hThread);

	for (i = 0; i < 200 && !complete(argv[3]); i++)
		Sleep(100);
	if (i == 200) {
		fprintf(stderr, "wingame: no report from lac\n");
		return 1;
	}
	printf("fetched\n");
	fflush(stdout);
	Sleep(INFINITE);
	return 0;
}
