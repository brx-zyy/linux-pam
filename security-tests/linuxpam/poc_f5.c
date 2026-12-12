#include <rpc/rpc.h>
#include <stdio.h>
#include <stdlib.h>
CLIENT *clnt_create(const char *h, const rpcprog_t p, const rpcvers_t v, const char *proto) {
    (void)h; (void)p; (void)v; (void)proto; return NULL;
}
int main(void) {
    CLIENT *clnt = clnt_create("unreachable.invalid", 1, 1, "udp");
    puts("clnt_create returned NULL");
    fflush(stdout);
    clnt->cl_auth = authunix_create_default();
    return 0;
}