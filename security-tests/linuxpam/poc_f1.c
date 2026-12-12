#include <security/pam_misc.h>
#include <security/pam_client.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
static int handler(void *appdata, pamc_bp_t *p) { (void)appdata; (void)p; return PAM_SUCCESS; }
int main(int argc, char **argv) {
    const char *kind = argc > 1 ? argv[1] : "bad";
    struct pam_message msg;
    const struct pam_message *msgs[] = { &msg };
    struct pam_response *resp = NULL;
    char *buf;
    pam_binary_handler_fn = handler;
    msg.msg_style = PAM_BINARY_PROMPT;
    if (!strcmp(kind, "good")) {
        buf = malloc(9); if (!buf) return 2;
        memset(buf, 0, 9); buf[3] = 9; buf[4] = PAM_BPC_OK;
        memcpy(buf + 5, "data", 4);
    } else {
        buf = strdup("x"); if (!buf) return 2;
    }
    msg.msg = buf;
    int rc = misc_conv(1, msgs, &resp, NULL);
    printf("misc_conv rc=%d\n", rc);
    free(buf);
    return 0;
}