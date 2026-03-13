#include "common.h"
#include <arpa/inet.h>
#include <sys/socket.h>

static int recv_all(int fd, void *buf, int len) {
    int got = 0;
    while (got < len) {
        int n = recv(fd, (char*)buf + got, len - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return 0;
}

int main(void) {
    setbuf(stdout, NULL);
    int server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(TCP_PORT);

    if (bind(server_fd, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }
    if (listen(server_fd, 4) < 0) { perror("listen"); return 1; }

    printf("[server] TCP listening on port %d\n", TCP_PORT);

    while (1) {
        int client_fd = accept(server_fd, NULL, NULL);
        if (client_fd < 0) { perror("accept"); continue; }
        printf("[server] client connected\n");

        SHA256_CTX sha;
        sha256_init(&sha);
        long total_bytes = 0, total_msgs = 0;
        long lost = 0;
        uint32_t expected_seq = 0;
        int mode_snw = 0;

        uint8_t *data_buf = NULL;
        uint32_t data_buf_sz = 0;

        while (1) {
            BlockHeader hdr;
            if (recv_all(client_fd, &hdr, HEADER_SIZE) < 0) break;

            if (hdr.size > data_buf_sz) {
                free(data_buf);
                data_buf = malloc(hdr.size);
                if (!data_buf) break;
                data_buf_sz = hdr.size;
            }

            if (recv_all(client_fd, data_buf, hdr.size) < 0) break;

            if (hdr.seq != expected_seq) lost += (hdr.seq - expected_seq);
            expected_seq = hdr.seq + 1;

            sha256_update(&sha, data_buf, hdr.size);
            total_bytes += hdr.size;
            total_msgs++;

            if (hdr.flags & FLAG_SNW) {
                mode_snw = 1;
                send(client_fd, "ACK", 4, 0);
            }

            if (hdr.flags & FLAG_LAST) break;
        }

        free(data_buf);
        close(client_fd);

        uint8_t hash[SHA256_DIGEST_LEN];
        char hex[SHA256_DIGEST_LEN * 2 + 1];
        sha256_final(&sha, hash);
        sha256_to_hex(hash, hex);

        printf("\n--- transfer complete ---\n");
        printf("protocol: TCP\n");
        printf("mode: %s\n", mode_snw ? "stop-and-wait" : "streaming");
        printf("messages received: %ld\n", total_msgs);
        printf("bytes received: %ld\n", total_bytes);
        if (lost > 0) printf("out-of-order detected: %ld\n", lost);
        printf("sha-256: %s\n\n", hex);
    }

    close(server_fd);
    return 0;
}
