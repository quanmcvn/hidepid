#include <stdio.h>
#include <unistd.h>
#include <string.h>
#include <ctype.h>

int main(int argc, char* argv[]) {
	int i = 0;
	int pid = getpid();
	char buffer[256];
	memset(buffer, 0, sizeof buffer);
	snprintf(buffer, sizeof buffer, "/proc/%d/comm", pid);
	FILE* f = fopen(buffer, "r");
	fgets(buffer, sizeof buffer, f);
	{
		size_t len = strlen(buffer);
		while (len > 0 && isspace((unsigned char)buffer[len - 1])) {
			buffer[len - 1] = '\0';
			len--;
		}
	}
	fclose(f);
	while (1) {
		printf("%s being called, pid = %d, comm = %s, time passed = %i seconds\n", argv[0], pid, buffer, i);
		++ i;
		sleep(1);
	}

	return 0;
}