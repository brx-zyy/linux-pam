#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int main(int argc, char **argv) {
    if (argc != 2) return 90;
    gid_t expected = (gid_t)strtoul(argv[1], NULL, 10);
    printf("setgid-helper: ruid=%d euid=%d rgid=%d egid=%d expected=%d\n",
           getuid(), geteuid(), getgid(), getegid(), (int)expected);
    return getegid() == expected ? 0 : 42;
}
