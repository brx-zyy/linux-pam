#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 3) return 90;
    gid_t expected = (gid_t)strtoul(argv[1], NULL, 10);
    int fd = open(argv[2], O_RDONLY);
    int readable = fd >= 0;
    if (fd >= 0) close(fd);
    printf("setgid-helper: ruid=%d euid=%d rgid=%d egid=%d expected=%d restricted_resource_readable=%d\n",
           getuid(), geteuid(), getgid(), getegid(), (int)expected, readable);
    return getegid() == expected && readable ? 0 : 42;
}
