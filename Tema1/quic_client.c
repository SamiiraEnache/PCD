#include "quic_common.h"

static int drive_conn(int sock, quiche_conn *conn,
                       struct sockaddr_storage *local_addr,
                       socklen_t local_addr_len) {
    static uint8_t buf[65535];
    while (1) {
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        memset(&peer, 0, sizeof(peer));

        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr*)&peer, &peer_len);
        if (n < 0) {
            if (errno == EWOULDBLOCK || errno == EAGAIN) break;
            perror("recvfrom"); return -1;
        }

        quiche_recv_info ri = {
            .from = (struct sockaddr*)&peer, .from_len = peer_len,
            .to   = (struct sockaddr*)local_addr, .to_len = local_addr_len,
        };
        ssize_t done = quiche_conn_recv(conn, buf, n, &ri);
        if (done < 0) { fprintf(stderr, "quiche_conn_recv: %zd\n", done); return -1; }
    }
    flush_egress(sock, conn);
    return quiche_conn_is_closed(conn) ? -1 : 0;
}

static quiche_conn *quic_connect(quiche_config *config, int sock,
                                   struct sockaddr_storage *local_addr,
                                   socklen_t local_addr_len,
                                   struct sockaddr *peer, socklen_t peer_len) {
    uint8_t scid[LOCAL_CONN_ID_LEN];
    if (gen_cid(scid, sizeof(scid)) < 0) return NULL;

    quiche_conn *conn = quiche_connect(SERVER_IP,
                                        scid, sizeof(scid),
                                        (struct sockaddr*)local_addr, local_addr_len,
                                        peer, peer_len, config);
    if (!conn) { fprintf(stderr, "quiche_connect failed\n"); return NULL; }

    flush_egress(sock, conn);

    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    while (!quiche_conn_is_established(conn)) {
        int t = (int)quiche_conn_timeout_as_millis(conn);
        if (t < 0 || t > 200) t = 200;
        poll(&pfd, 1, t);
        quiche_conn_on_timeout(conn);
        if (drive_conn(sock, conn, local_addr, local_addr_len) < 0) {
            quiche_conn_free(conn); return NULL;
        }
    }
    return conn;
}

static int stream_write_all(int sock, quiche_conn *conn, uint64_t stream_id,
                              const uint8_t *data, size_t len, bool fin,
                              struct sockaddr_storage *local_addr,
                              socklen_t local_addr_len) {
    size_t off = 0;
    struct pollfd pfd = { .fd = sock, .events = POLLIN };

    while (off < len) {
        ssize_t n = quiche_conn_stream_send(conn, stream_id,
                                             data + off, len - off,
                                             false);
        if (n == QUICHE_ERR_DONE) {
            flush_egress(sock, conn);
            poll(&pfd, 1, 10);
            quiche_conn_on_timeout(conn);
            drive_conn(sock, conn, local_addr, local_addr_len);
            continue;
        }
        if (n < 0) return -1;
        off += n;
        if (off < len) flush_egress(sock, conn);
    }

    if (fin) {
        for (int retry = 0; retry < 50; retry++) {
            ssize_t n = quiche_conn_stream_send(conn, stream_id, NULL, 0, true);
            if (n != QUICHE_ERR_DONE) break;
            flush_egress(sock, conn);
            poll(&pfd, 1, 10);
            quiche_conn_on_timeout(conn);
            drive_conn(sock, conn, local_addr, local_addr_len);
        }
    }
    flush_egress(sock, conn);
    return 0;
}

static int read_ack(int sock, quiche_conn *conn, uint64_t stream_id,
                     struct sockaddr_storage *local_addr, socklen_t local_addr_len) {
    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    for (int i = 0; i < 200; i++) {
        int t = (int)quiche_conn_timeout_as_millis(conn);
        if (t < 0 || t > 100) t = 100;
        poll(&pfd, 1, t);
        quiche_conn_on_timeout(conn);
        drive_conn(sock, conn, local_addr, local_addr_len);

        uint8_t ack[4]; bool fin = false;
        ssize_t n = quiche_conn_stream_recv(conn, stream_id, ack, sizeof(ack), &fin);
        if (n >= 3 && memcmp(ack, "ACK", 3) == 0) return 0;
    }
    return -1;
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "usage: %s <block_size> <total_mb> [snw]\n", argv[0]);
        return 1;
    }

    int block_size  = atoi(argv[1]);
    long total_mb   = atol(argv[2]);
    int  snw        = (argc > 3 && strcmp(argv[3], "snw") == 0);
    long total_bytes = total_mb * 1024L * 1024L;

    if (block_size < 1 || block_size > 65535) {
        fprintf(stderr, "block_size must be 1..65535\n"); return 1;
    }

    quiche_config *config = create_client_config();
    if (!config) { fprintf(stderr, "failed to create config\n"); return 1; }

    struct addrinfo hints = { .ai_family=PF_UNSPEC, .ai_socktype=SOCK_DGRAM, .ai_protocol=IPPROTO_UDP };
    struct addrinfo *peer_ai;
    if (getaddrinfo(SERVER_IP, QUIC_PORT_STR, &hints, &peer_ai) != 0) {
        perror("getaddrinfo"); return 1;
    }

    struct sockaddr_storage local_addr;
    socklen_t local_addr_len;
    int sock = create_udp_socket("0.0.0.0", "0", &local_addr, &local_addr_len);
    if (sock < 0) return 1;

    quiche_conn *conn = quic_connect(config, sock, &local_addr, local_addr_len,
                                      peer_ai->ai_addr, peer_ai->ai_addrlen);
    freeaddrinfo(peer_ai);
    if (!conn) { fprintf(stderr, "connection failed\n"); return 1; }

    fprintf(stderr, "[client] connected to server\n");

    uint8_t *buf = malloc(block_size + HEADER_SIZE);
    if (!buf) return 1;

    SHA256_CTX sha;
    sha256_init(&sha);

    uint64_t stream_id = 0;
    long bytes_remaining = total_bytes;
    long total_msgs = 0;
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

        bool last = (bytes_remaining - chunk <= 0);

        if (stream_write_all(sock, conn, stream_id,
                              buf, HEADER_SIZE + chunk, last,
                              &local_addr, local_addr_len) < 0) {
            fprintf(stderr, "[client] stream write failed at seq %u\n", seq);
            break;
        }

        if (snw) {
            if (read_ack(sock, conn, stream_id, &local_addr, local_addr_len) < 0)
                fprintf(stderr, "[client] no ack for seq %u\n", seq);
        }

        bytes_remaining -= chunk;
        global_off      += chunk;
        total_msgs++;
        seq++;
    }

    double elapsed = now_sec() - t_start;
    free(buf);

    struct pollfd pfd = { .fd = sock, .events = POLLIN };
    for (int i = 0; i < 100 && !quiche_conn_is_closed(conn); i++) {
        poll(&pfd, 1, 50);
        quiche_conn_on_timeout(conn);
        drive_conn(sock, conn, &local_addr, local_addr_len);
    }

    quiche_conn_free(conn);
    quiche_config_free(config);
    close(sock);

    uint8_t hash[SHA256_DIGEST_LEN];
    char hex[SHA256_DIGEST_LEN * 2 + 1];
    sha256_final(&sha, hash);
    sha256_to_hex(hash, hex);

    double mb = total_bytes / (1024.0 * 1024.0);

    printf("\n--- done ---\n");
    printf("protocol: QUIC\n");
    printf("mode: %s\n", snw ? "stop-and-wait" : "streaming");
    printf("block size: %d bytes\n", block_size);
    printf("messages sent: %ld\n", total_msgs);
    printf("bytes sent: %ld (%.0f MB)\n", total_bytes, mb);
    printf("time: %.4f s\n", elapsed);
    printf("throughput: %.2f MB/s\n", mb / elapsed);
    printf("sha-256: %s\n\n", hex);

    return 0;
}
