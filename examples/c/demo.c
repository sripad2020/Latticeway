
#include <stdio.h>
#include <string.h>
#include "latticeway.h"

static int check(int rc, const char *what) {
    if (rc != ZT_STATUS_OK) {
        char err[1024];
        zt_last_error(err, sizeof err);
        fprintf(stderr, "%s failed (%d): %s\n", what, rc, err);
    }
    return rc;
}

static void join(char *out, size_t n, const char *a, const char *b) {
    snprintf(out, n, "%s/%s", a, b);
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <work dir>\n", argv[0]);
        return 2;
    }
    const char *root = argv[1];
    char gw[512], cl[512], gw_cfg[512], cl_cfg[512], req[512], cap[512], file[512];
    char peer[64], addr[128], msg[512];
    join(gw, sizeof gw, root, "gateway");
    join(cl, sizeof cl, root, "client");
    join(gw_cfg, sizeof gw_cfg, gw, "server.toml");
    join(cl_cfg, sizeof cl_cfg, cl, "client.toml");
    join(req, sizeof req, cl, "enrollment-request.json");
    join(cap, sizeof cap, root, "capsule.json");
    join(file, sizeof file, root, "hello.txt");

    printf("latticeway %s\n", zt_version());
    if (check(zt_server_init(gw, "gw-c", "127.0.0.1:0", "127.0.0.1:1", 1, peer, sizeof peer), "server init")) return 1;
    printf("gateway peer id %s\n", peer);
    if (check(zt_client_init(cl, "c-client", 1, peer, sizeof peer), "client init")) return 1;
    if (check(zt_server_approve(gw_cfg, req, "ztop", cap), "approve")) return 1;
    if (check(zt_client_import(cl_cfg, cap), "import")) return 1;

    ZtGateway *g = zt_gateway_start(gw_cfg);
    if (!g) { check(ZT_STATUS_ERROR, "gateway start"); return 1; }
    zt_gateway_address(g, addr, sizeof addr);
    printf("gateway listening on %s\n", addr);

    ZtClient *c = zt_client_connect(cl_cfg, addr);
    if (!c) { check(ZT_STATUS_ERROR, "connect"); zt_gateway_stop(g); return 1; }
    double rtt = 0, trust = 0;
    if (check(zt_client_ping(c, &rtt, &trust), "ping") == ZT_STATUS_OK)
        printf("ping %.3f ms, trust %.1f\n", rtt, trust);

    FILE *f = fopen(file, "wb");
    if (!f) { perror("fopen"); return 1; }
    fputs("hello from C over a post-quantum QUIC channel\n", f);
    fclose(f);
    int accepted = 0;
    int rc = check(zt_client_send_file(c, file, &accepted, msg, sizeof msg), "send file");
    if (rc == ZT_STATUS_OK) printf("file %s: %s\n", accepted ? "stored as" : "rejected", msg);

    zt_client_free(c);
    zt_gateway_stop(g);
    return (rc == ZT_STATUS_OK && accepted) ? 0 : 1;
}
