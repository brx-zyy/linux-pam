#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <security/pam_appl.h>
#include "modules/pam_group/pam_group.c"

void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...) {
    (void)pamh; (void)priority;
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); fputc('\n', stderr); va_end(ap);
}
int pam_modutil_read(int fd, char *buffer, int count) { return (int)read(fd, buffer, (size_t)count); }
int pam_modutil_user_in_group_nam_nam(pam_handle_t *pamh, const char *user, const char *group) { (void)pamh; (void)user; (void)group; return 0; }
struct group *pam_modutil_getgrnam(pam_handle_t *pamh, const char *name) { (void)pamh; return getgrnam(name); }

static int write_rule(const char *user, const char *timefield, const char *group) {
    const char *path = getenv("PAM_GROUP_TEST_CONFIG");
    if (!path || !*path) path = "/tmp/group.conf";
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fprintf(f, "pamf2;tty1;%s;%s;%s\n", user, timefield, group);
    return fclose(f);
}

static int test_conversation(int num_msg, const struct pam_message **msg,
                             struct pam_response **resp, void *data) {
    (void)num_msg; (void)msg; (void)resp; (void)data;
    return PAM_CONV_ERR;
}
static int run_setcred(const char *user) {
    struct pam_conv conv = { .conv = test_conversation, .appdata_ptr = NULL };
    pam_handle_t *pamh = NULL;
    int rc = pam_start("pamf2", user, &conv, &pamh);
    if (rc != PAM_SUCCESS) return rc;
    rc = pam_set_item(pamh, PAM_TTY, "tty1");
    if (rc == PAM_SUCCESS)
        rc = pam_sm_setcred(pamh, PAM_ESTABLISH_CRED, 0, NULL);
    pam_end(pamh, rc);
    return rc;
}

static int has_gid(gid_t gid) {
    int n = getgroups(0, NULL);
    gid_t *g = calloc((size_t)(n > 0 ? n : 1), sizeof(gid_t));
    if (!g) return 0;
    if (n > 0 && getgroups(n, g) < 0) { free(g); return 0; }
    int found = 0;
    for (int i = 0; i < n; ++i) if (g[i] == gid) found = 1;
    free(g);
    return found;
}
static int copy_file(const char *src, const char *dst) {
    int in = open(src, O_RDONLY), out = -1;
    if (in < 0) return -1;
    out = open(dst, O_WRONLY|O_CREAT|O_EXCL, 0700);
    if (out < 0) { close(in); return -1; }
    char buf[8192]; ssize_t n;
    while ((n = read(in, buf, sizeof(buf))) > 0) {
        ssize_t off = 0;
        while (off < n) {
            ssize_t w = write(out, buf + off, (size_t)(n - off));
            if (w < 0) { close(in); close(out); return -1; }
            off += w;
        }
    }
    close(in); close(out);
    return n < 0 ? -1 : 0;
}
int main(int argc, char **argv) {
    if (argc != 5 || geteuid() != 0) {
        fprintf(stderr, "usage: %s USER GROUP HELPER DIRECTORY (must run as root)\n", argv[0]);
        return 2;
    }
    const char *user = argv[1], *group = argv[2], *helper = argv[3], *dir = argv[4];
    struct passwd *pw = getpwnam(user);
    struct group *gr = getgrnam(group);
    if (!pw || !gr) { fprintf(stderr, "missing test account/group\n"); return 3; }
    time_t now = time(NULL); struct tm *tm = localtime(&now);
    if (!tm || (tm->tm_hour == 0 && tm->tm_min <= 1)) {
        fprintf(stderr, "skip: valid control window overlaps current time\n"); return 77;
    }
    if (write_rule(user, "Al0000-0001", group) != 0) { perror("write valid rule"); return 4; }
    int valid_rc = run_setcred(user);
    int valid_gid = has_gid(gr->gr_gid);
    printf("valid-outside-window: rc=%d restricted_gid_present=%d\n", valid_rc, valid_gid);
    if (valid_rc != PAM_SUCCESS || valid_gid) return 5;

    if (write_rule(user, "Al00zz-0001", group) != 0) { perror("write malformed rule"); return 6; }
    int malformed_rc = check_account((pam_handle_t *)0x1, "pamf2", "tty1", user);
    int malformed_gid = has_gid(gr->gr_gid);
    printf("malformed-time: rc=%d restricted_gid_present=%d gid=%d\n",
           malformed_rc, malformed_gid, (int)gr->gr_gid);
    if (malformed_rc != PAM_SUCCESS || !malformed_gid) return 7;

    char path[4096];
    if (snprintf(path, sizeof(path), "%s/pamf2-sgid-helper", dir) >= (int)sizeof(path)) return 8;
    char resource[4096];\n    if (snprintf(resource, sizeof(resource), "%s/restricted.txt", dir) >= (int)sizeof(resource)) return 8;\n    pid_t child = fork();
    if (child < 0) return 9;
    if (child == 0) {
        if (setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
            setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid)) _exit(20);
        if (copy_file(helper, path) != 0) _exit(21);
        if (chmod(path, 02755) != 0) _exit(22);
        struct stat st;
        if (stat(path, &st) != 0 || st.st_gid != gr->gr_gid || !(st.st_mode & S_ISGID)) _exit(23);
        _exit(0);
    }
    int status;
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "could not create group-owned setgid helper (status=%d)\n", status);
        return 10;
    }
    struct stat st;
    if (stat(path, &st) != 0) { perror("stat helper"); return 11; }
    printf("created-helper: uid=%d gid=%d mode=%04o\n", st.st_uid, st.st_gid, st.st_mode & 07777);
    if (st.st_gid != gr->gr_gid || !(st.st_mode & S_ISGID)) return 12;

    child = fork();
    if (child < 0) return 13;
    if (child == 0) {
        if (setgroups(0, NULL) ||
            setresgid(pw->pw_gid, pw->pw_gid, pw->pw_gid) ||
            setresuid(pw->pw_uid, pw->pw_uid, pw->pw_uid)) _exit(30);
        char expected[32];
        snprintf(expected, sizeof(expected), "%d", (int)gr->gr_gid);
        execl(path, path, expected, resource, (char *)NULL);
        _exit(31);
    }
    if (waitpid(child, &status, 0) < 0 || !WIFEXITED(status)) return 14;
    int helper_rc = WEXITSTATUS(status);
    printf("fresh-session-exec: helper_exit=%d (0 means restricted effective GID recovered)\n", helper_rc);
    const char *expect = getenv("PAMF2_EXPECT_PERSIST");
    if (expect && !strcmp(expect, "no")) {
        if (helper_rc != 42) return 15;
        puts("NOSUID_CONTROL_CONFIRMED_SETGID_IGNORED");
    } else {
        if (helper_rc != 0) return 16;
        puts("F2_PERSISTENT_GROUP_ACCESS_CONFIRMED");
    }
    return 0;
}
