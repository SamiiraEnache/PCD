#include "common.h"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <sys/time.h>

#define SNW_TIMEOUT_MS 2000
#define SNW_RETRIES    5

static int set_rcvtimeo(int sock, int ms) {
    struct timeval tv;
    tv.tv_sec  = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    return setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <block_size> <total_mb> [snw]\n", argv[0]);
        fprintf(stderr, "  block_size: 1..%d bytes (UDP max payload limit)\n", UDP_MAX_BLOCK);
        fprintf(stderr, "  total_mb:   e.g. 500 or 1024\n");
        fprintf(stderr, "  snw:        optional, enables stop-and-wait\n");
        return 1;
    }

    int block_size = atoi(argv[1]);
    long total_mb  = atol(argv[2]);
    int  snw       = (argc > 3 && strcmp(argv[3], "snw") == 0);

    if (block_size < 1) block_size = 1;
    if (block_size > UDP_MAX_BLOCK) {
        fprintf(stderr, "warning: block_size capped at %d for UDP\n", UDP_MAX_BLOCK);
        block_size = UDP_MAX_BLOCK;
    }

    long total_bytes = total_mb * 1024L * 1024L;

    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); return 1; }

    struct sockaddr_in srv = {0};
    srv.sin_family = AF_INET;
    srv.sin_port   = htons(UDP_PORT);
    inet_pton(AF_INET, SERVER_IP, &srv.sin_addr);

    if (snw) set_rcvtimeo(sock, SNW_TIMEOUT_MS);

    uint8_t *buf = malloc(block_size + HEADER_SIZE);
    if (!buf) { perror("malloc"); return 1; }

    SHA256_CTX sha;
    sha256_init(&sha);

    long bytes_remaining = total_bytes;
    long total_msgs = 0, total_sent_bytes = 0;
    long retransmits = 0;
    uint32_t seq = 0;
    long global_off = 0;

    double t_start = now_sec();

    while (bytes_remaining > 0) {
        uint32_t chunk = (bytes_remaining < block_size) ? (uint32_t)bytes_remaining : (uint32_t)block_size;

        uint8_t *data = buf + HEADER_SIZE;
        fill_block(data, chunk, global_off);
        sha256_update(&sha, data, chunk);

        BlockHeader *hdr = (BlockHeader*)buf;
        hdr->seq   = seq;
        hdr->size  = chunk;
        hdr->flags = 0;
        if (snw)                          hdr->flags |= FLAG_SNW;
        if (bytes_remaining - chunk <= 0) hdr->flags |= FLAG_LAST;

        ssize_t pkt_len = HEADER_SIZE + chunk;

        if (!snw) {
            sendto(sock, buf, pkt_len, 0, (struct sockaddr*)&srv, sizeof(srv));
        } else {
            int acked = 0;
            for (int attempt = 0; attempt < SNW_RETRIES && !acked; attempt++) {
                if (attempt > 0) retransmits++;
                sendto(sock, buf, pkt_len, 0, (struct sockaddr*)&srv, sizeof(srv));

                BlockHeader ack;
                struct sockaddr_in from;
                socklen_t from_len = sizeof(from);
                ssize_t n = recvfrom(sock, &ack, sizeof(ack), 0,
                                     (struct sockaddr*)&from, &from_len);
                if (n >= HEADER_SIZE && ack.seq == seq && (ack.flags & FLAG_SNW))
                    acked = 1;
            }
            if (!acked)
                fprintf(stderr, "[client] no ack for seq %u after %d attempts\n",
                        seq, SNW_RETRIES);
        }

        bytes_remaining -= chunk;
        global_off      += chunk;
        total_sent_bytes += pkt_len;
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
    printf("protocol: UDP\n");
    printf("mode: %s\n", snw ? "stop-and-wait" : "streaming");
    printf("block size: %d bytes\n", block_size);
    printf("messages sent: %ld\n", total_msgs);
    printf("bytes sent: %ld (%.0f MB)\n", total_bytes, mb);
    printf("time: %.4f s\n", elapsed);
    printf("throughput: %.2f MB/s\n", mb / elapsed);
    if (snw && retransmits > 0)
        printf("retransmits: %ld\n", retransmits);
    printf("sha-256: %s\n\n", hex);

    return 0;
}
