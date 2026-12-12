#include "config.h"
#include <stdio.h>
#include <stdarg.h>
#include <grp.h>
#include <unistd.h>
#include "modules/pam_group/pam_group.c"
void pam_syslog(const pam_handle_t *pamh, int priority, const char *fmt, ...) {
    (void)pamh; (void)priority;
    va_list ap; va_start(ap, fmt); vfprintf(stderr, fmt, ap); fputc('\n', stderr); va_end(ap);
}
int pam_modutil_read(int fd, char *buffer, int count) { return (int)read(fd, buffer, (size_t)count); }
int pam_modutil_user_in_group_nam_nam(pam_handle_t *pamh, const char *user, const char *group) { (void)pamh; (void)user; (void)group; return 0; }
struct group *pam_modutil_getgrnam(pam_handle_t *pamh, const char *name) {
    (void)pamh; return getgrnam(name);
}
static int run_case(const char *label, const char *timefield) {
    char conf_path[1024];
    if (snprintf(conf_path, sizeof(conf_path), "%s/group.conf", SCONFIG_DIR) >= (int)sizeof(conf_path)) return 89;
    FILE *f = fopen(conf_path, "w");
    if (!f) { perror("fopen"); fprintf(stderr, "config path: %s\\n", conf_path); return 90; }
    fprintf(f, "tstpamgrp;tty1;root;%s;shadow\n", timefield);
    fclose(f);
    int before_n = getgroups(0, NULL);
    gid_t before[256]; if (before_n > 256) return 91;
    if (before_n > 0) getgroups(before_n, before);
    int rc = check_account((pam_handle_t *)0x1, "tstpamgrp", "tty1", "root");
    int after_n = getgroups(0, NULL);
    gid_t after[256]; if (after_n > 256) return 92;
    if (after_n > 0) getgroups(after_n, after);
    struct group *shadow = getgrnam("shadow");
    int has_shadow = 0;
    if (shadow) for (int i=0;i<after_n;i++) if (after[i] == shadow->gr_gid) has_shadow=1;
    printf("%s: rc=%d groups_before=%d groups_after=%d shadow_gid=%d shadow_present=%d\n", label, rc, before_n, after_n, shadow ? shadow->gr_gid : -1, has_shadow);
    return rc;
}
int main(void) {
    time_t t=time(NULL); struct tm *tm=localtime(&t);
    if (!tm || (tm->tm_hour==0 && tm->tm_min<=1)) { fprintf(stderr,"skip: chosen valid control window may include current time\n"); return 77; }
    int valid=run_case("valid-outside-window", "Al0000-0001");
    int malformed=run_case("malformed-time", "Al00zz-0001");
    return (valid == PAM_SUCCESS && malformed == PAM_SUCCESS) ? 0 : 1;
}