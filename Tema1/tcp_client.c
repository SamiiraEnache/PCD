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

static int send_all(int fd, const void *buf, int len) {
    int sent = 0;
    while (sent < len) {
        int n = send(fd, (const char*)buf + sent, len - sent, 0);
        if (n <= 0) return -1;
        sent += n;
    }
    return 0;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <block_size> <total_mb> [snw]\n", argv[0]);
        fprintf(stderr, "  block_size: 1..65535 bytes\n");
        fprintf(stderr, "  total_mb:   e.g. 500 or 1024\n");
        fprintf(stderr, "  snw:        optional, enables stop-and-wait\n");
        return 1;
    }

    int block_size  = atoi(argv[1]);
    long total_mb   = atol(argv[2]);
    int  snw        = (argc > 3 && strcmp(argv[3], "snw") == 0);
    long total_bytes = total_mb * 1024L * 1024L;

    if (block_size < 1 || block_size > 65535) {
        fprintf(stderr, "block_size must be between 1 and 65535\n");
        return 1;
    }

    int sock = socket(AF_INET, SOCK_STREAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(TCP_PORT);
    inet_pton(AF_INET, SERVER_IP, &addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        perror("connect"); return 1;
    }

    uint8_t *buf = malloc(block_size);
    if (!buf) { perror("malloc"); return 1; }

    SHA256_CTX sha;
    sha256_init(&sha);

    long bytes_remaining = total_bytes;
    long total_msgs = 0;
    uint32_t seq = 0;
    long global_off = 0;

    char ack_buf[4];
    double t_start = now_sec();

    while (bytes_remaining > 0) {
        uint32_t chunk = (bytes_remaining < block_size) ? (uint32_t)bytes_remaining : (uint32_t)block_size;

        fill_block(buf, chunk, global_off);
        sha256_update(&sha, buf, chunk);

        BlockHeader hdr;
        hdr.seq   = seq;
        hdr.size  = chunk;
        hdr.flags = 0;
        if (snw)          hdr.flags |= FLAG_SNW;
        if (bytes_remaining - chunk <= 0) hdr.flags |= FLAG_LAST;

        if (send_all(sock, &hdr, HEADER_SIZE) < 0) break;
        if (send_all(sock, buf, chunk) < 0) break;

        if (snw) {
            if (recv_all(sock, ack_buf, 4) < 0) break;
        }

        bytes_remaining -= chunk;
        global_off += chunk;
        total_msgs++;
        seq++;
    }

    double elapsed = now_sec() - t_start;
    free(buf);
    close(sock);

    uint8_t hash[SHA256_DIGEST_LEN];
    char hex[SHA256_DIGEST_LEN * 2 + 1];
    sha256_final(&sha, hash);
    sha256_to_hex(hash, hex);

    double mb = total_bytes / (1024.0 * 1024.0);

    printf("\n--- done ---\n");
    printf("protocol: TCP\n");
    printf("mode: %s\n", snw ? "stop-and-wait" : "streaming");
    printf("block size: %d bytes\n", block_size);
    printf("messages sent: %ld\n", total_msgs);
    printf("bytes sent: %ld (%.0f MB)\n", total_bytes, mb);
    printf("time: %.4f s\n", elapsed);
    printf("throughput: %.2f MB/s\n", mb / elapsed);
    printf("sha-256: %s\n\n", hex);

    return 0;
}
