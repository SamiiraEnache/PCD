#include "common.h"
#include <arpa/inet.h>
#include <sys/socket.h>

int main(void) {
    setbuf(stdout, NULL);
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {0};
    addr.sin_family      = AF_INET;
    addr.sin_addr.s_addr = INADDR_ANY;
    addr.sin_port        = htons(UDP_PORT);

    if (bind(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("bind"); return 1;
    }

    printf("[server] UDP listening on port %d\n", UDP_PORT);

    uint8_t *buf = malloc(UDP_MAX_BLOCK + HEADER_SIZE);
    if (!buf) return 1;

    SHA256_CTX sha;
    sha256_init(&sha);
    long total_bytes = 0, total_msgs = 0;
    long lost = 0;
    uint32_t expected_seq = 0;
    int in_session = 0;

    struct sockaddr_in client_addr;
    socklen_t client_len = sizeof(client_addr);

    while (1) {
        ssize_t n = recvfrom(sock, buf, UDP_MAX_BLOCK + HEADER_SIZE, 0,
                             (struct sockaddr*)&client_addr, &client_len);
        if (n < HEADER_SIZE) continue;

        BlockHeader hdr;
        memcpy(&hdr, buf, HEADER_SIZE);
        uint8_t *data = buf + HEADER_SIZE;
        uint32_t data_len = (uint32_t)(n - HEADER_SIZE);

        if (!in_session) {
            sha256_init(&sha);
            total_bytes = 0; total_msgs = 0; lost = 0;
            expected_seq = 0;
            in_session = 1;
            printf("[server] new session started (block_size ~%u, mode: %s)\n",
                   hdr.size, (hdr.flags & FLAG_SNW) ? "stop-and-wait" : "streaming");
        }

        if (hdr.seq != expected_seq)
            lost += (long)(hdr.seq - expected_seq);
        expected_seq = hdr.seq + 1;

        sha256_update(&sha, data, data_len);
        total_bytes += data_len;
        total_msgs++;

        if (hdr.flags & FLAG_SNW) {
            BlockHeader ack = {0};
            ack.seq   = hdr.seq;
            ack.size  = 0;
            ack.flags = FLAG_SNW;
            sendto(sock, &ack, HEADER_SIZE, 0,
                   (struct sockaddr*)&client_addr, client_len);
        }

        if (hdr.flags & FLAG_LAST) {
            uint8_t hash[SHA256_DIGEST_LEN];
            char hex[SHA256_DIGEST_LEN * 2 + 1];
            sha256_final(&sha, hash);
            sha256_to_hex(hash, hex);

            printf("\n--- transfer complete ---\n");
            printf("protocol: UDP\n");
            printf("messages received: %ld\n", total_msgs);
            printf("bytes received: %ld\n", total_bytes);
            printf("packets lost (gap in seq): %ld\n", lost);
            if (lost > 0)
                printf("  -> sha-256 mismatch expected (packet loss)\n");
            printf("sha-256: %s\n\n", hex);

            in_session = 0;
        }
    }

    free(buf);
    close(sock);
    return 0;
}
