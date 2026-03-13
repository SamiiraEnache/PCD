#include "quic_common.h"

#define MAX_CONNECTIONS  4
#define MAX_TOKEN_LEN    (sizeof("quiche") - 1 + sizeof(struct sockaddr_storage) + QUICHE_MAX_CONN_ID_LEN)
#define STREAM_BUF_SIZE  (128 * 1024)

static void mint_token(const uint8_t *dcid, size_t dcid_len,
                        struct sockaddr_storage *addr, socklen_t addr_len,
                        uint8_t *token, size_t *token_len) {
    memcpy(token, "quiche", sizeof("quiche") - 1);
    memcpy(token + sizeof("quiche") - 1, addr, addr_len);
    memcpy(token + sizeof("quiche") - 1 + addr_len, dcid, dcid_len);
    *token_len = sizeof("quiche") - 1 + addr_len + dcid_len;
}

static bool validate_token(const uint8_t *token, size_t token_len,
                            struct sockaddr_storage *addr, socklen_t addr_len,
                            uint8_t *odcid, size_t *odcid_len) {
    if (token_len < sizeof("quiche") - 1 ||
        memcmp(token, "quiche", sizeof("quiche") - 1) != 0) return false;
    token += sizeof("quiche") - 1; token_len -= sizeof("quiche") - 1;
    if (token_len < (size_t)addr_len || memcmp(token, addr, addr_len) != 0) return false;
    token += addr_len; token_len -= addr_len;
    if (*odcid_len < token_len) return false;
    memcpy(odcid, token, token_len);
    *odcid_len = token_len;
    return true;
}

typedef struct {
    quiche_conn *conn;
    struct sockaddr_storage peer_addr;
    socklen_t peer_addr_len;
    uint8_t cid[LOCAL_CONN_ID_LEN];

    SHA256_CTX sha;
    long total_bytes;
    long total_msgs;
    int  done;

    uint8_t  stream_buf[STREAM_BUF_SIZE];
    size_t   stream_buf_len;
} ConnEntry;

static ConnEntry conn_table[MAX_CONNECTIONS];
static int conn_count = 0;

static ConnEntry *find_conn(const uint8_t *dcid, size_t dcid_len) {
    for (int i = 0; i < conn_count; i++)
        if (dcid_len == LOCAL_CONN_ID_LEN &&
            memcmp(conn_table[i].cid, dcid, LOCAL_CONN_ID_LEN) == 0)
            return &conn_table[i];
    return NULL;
}

static ConnEntry *add_conn(quiche_conn *conn, const uint8_t *cid,
                            struct sockaddr_storage *peer, socklen_t peer_len) {
    if (conn_count >= MAX_CONNECTIONS) { fprintf(stderr, "[server] table full\n"); return NULL; }
    ConnEntry *e = &conn_table[conn_count++];
    e->conn = conn;
    memcpy(e->cid, cid, LOCAL_CONN_ID_LEN);
    memcpy(&e->peer_addr, peer, peer_len);
    e->peer_addr_len = peer_len;
    sha256_init(&e->sha);
    e->total_bytes = e->total_msgs = e->done = 0;
    e->stream_buf_len = 0;
    return e;
}

static void remove_conn(int idx) {
    quiche_conn_free(conn_table[idx].conn);
    conn_table[idx] = conn_table[--conn_count];
}

static void process_streams(ConnEntry *e, int sock) {
    static uint8_t rbuf[65536];
    uint64_t stream_id;
    quiche_stream_iter *it = quiche_conn_readable(e->conn);

    while (quiche_stream_iter_next(it, &stream_id)) {
        while (1) {
            bool fin = false;
            ssize_t n = quiche_conn_stream_recv(e->conn, stream_id,
                                                 rbuf, sizeof(rbuf), &fin);
            if (n == QUICHE_ERR_DONE || n == 0) break;
            if (n < 0) break;

            if (e->stream_buf_len + (size_t)n > STREAM_BUF_SIZE) {
                fprintf(stderr, "[server] stream_buf overflow\n"); break;
            }
            memcpy(e->stream_buf + e->stream_buf_len, rbuf, n);
            e->stream_buf_len += n;

            while (e->stream_buf_len >= (size_t)HEADER_SIZE) {
                BlockHeader hdr;
                memcpy(&hdr, e->stream_buf, HEADER_SIZE);

                if (e->stream_buf_len < (size_t)HEADER_SIZE + hdr.size) break;

                uint8_t *data = e->stream_buf + HEADER_SIZE;
                sha256_update(&e->sha, data, hdr.size);
                e->total_bytes += hdr.size;
                e->total_msgs++;

                if (hdr.flags & FLAG_SNW) {
                    quiche_conn_stream_send(e->conn, stream_id,
                                            (uint8_t*)"ACK\0", 4, false);
                    flush_egress(sock, e->conn);
                }

                if (hdr.flags & FLAG_LAST) {
                    uint8_t hash[SHA256_DIGEST_LEN];
                    char hex[SHA256_DIGEST_LEN * 2 + 1];
                    sha256_final(&e->sha, hash);
                    sha256_to_hex(hash, hex);

                    printf("\n--- transfer complete ---\n");
                    printf("protocol: QUIC\n");
                    printf("messages received: %ld\n", e->total_msgs);
                    printf("bytes received: %ld\n", e->total_bytes);
                    printf("sha-256: %s\n\n", hex);

                    e->done = 1;
                    quiche_conn_close(e->conn, true, 0, NULL, 0);
                }

                size_t consumed = HEADER_SIZE + hdr.size;
                memmove(e->stream_buf, e->stream_buf + consumed,
                        e->stream_buf_len - consumed);
                e->stream_buf_len -= consumed;
            }
        }
    }
    quiche_stream_iter_free(it);
}

int main(int argc, char *argv[]) {
    setbuf(stdout, NULL);
    const char *cert = (argc > 1) ? argv[1] : "server.cert";
    const char *key  = (argc > 2) ? argv[2] : "server.key";

    quiche_config *config = create_server_config(cert, key);
    if (!config) { fprintf(stderr, "failed to create config\n"); return 1; }

    struct sockaddr_storage local_addr;
    socklen_t local_addr_len;
    int sock = create_udp_socket(SERVER_IP, QUIC_PORT_STR, &local_addr, &local_addr_len);
    if (sock < 0) return 1;

    printf("[server] QUIC listening on %s:%d  (quiche %s)\n",
           SERVER_IP, QUIC_PORT, quiche_version());

    static uint8_t buf[65535];
    static uint8_t out[MAX_DATAGRAM_SIZE];

    for (;;) {
        int timeout_ms = 100;
        for (int i = 0; i < conn_count; i++) {
            int t = (int)quiche_conn_timeout_as_millis(conn_table[i].conn);
            if (t >= 0 && t < timeout_ms) timeout_ms = t;
        }

        struct pollfd pfd = { .fd = sock, .events = POLLIN };
        poll(&pfd, 1, timeout_ms);

        while (1) {
            struct sockaddr_storage peer;
            socklen_t peer_len = sizeof(peer);
            memset(&peer, 0, sizeof(peer));

            ssize_t read_len = recvfrom(sock, buf, sizeof(buf), 0,
                                        (struct sockaddr*)&peer, &peer_len);
            if (read_len < 0) {
                if (errno == EWOULDBLOCK || errno == EAGAIN) break;
                perror("recvfrom"); break;
            }

            uint8_t type;
            uint32_t version;
            uint8_t scid[QUICHE_MAX_CONN_ID_LEN], dcid[QUICHE_MAX_CONN_ID_LEN];
            size_t  scid_len = sizeof(scid), dcid_len = sizeof(dcid);
            uint8_t token[MAX_TOKEN_LEN];
            size_t  token_len = sizeof(token);

            int rc = quiche_header_info(buf, read_len, LOCAL_CONN_ID_LEN,
                                        &version, &type,
                                        scid, &scid_len,
                                        dcid, &dcid_len,
                                        token, &token_len);
            if (rc < 0) { fprintf(stderr, "[server] bad header: %d\n", rc); continue; }

            ConnEntry *entry = find_conn(dcid, dcid_len);

            if (entry == NULL) {
                if (!quiche_version_is_supported(version)) {
                    ssize_t w = quiche_negotiate_version(scid, scid_len, dcid, dcid_len,
                                                          out, sizeof(out));
                    if (w > 0) sendto(sock, out, w, 0, (struct sockaddr*)&peer, peer_len);
                    continue;
                }

                if (token_len == 0) {
                    uint8_t new_cid[LOCAL_CONN_ID_LEN];
                    if (gen_cid(new_cid, sizeof(new_cid)) < 0) continue;
                    uint8_t retry_tok[MAX_TOKEN_LEN];
                    size_t  retry_tok_len;
                    mint_token(dcid, dcid_len, &peer, peer_len, retry_tok, &retry_tok_len);
                    ssize_t w = quiche_retry(scid, scid_len, dcid, dcid_len,
                                             new_cid, LOCAL_CONN_ID_LEN,
                                             retry_tok, retry_tok_len,
                                             version, out, sizeof(out));
                    if (w > 0) sendto(sock, out, w, 0, (struct sockaddr*)&peer, peer_len);
                    continue;
                }

                uint8_t odcid[QUICHE_MAX_CONN_ID_LEN];
                size_t  odcid_len = sizeof(odcid);
                if (!validate_token(token, token_len, &peer, peer_len, odcid, &odcid_len)) {
                    fprintf(stderr, "[server] invalid token\n"); continue;
                }

                quiche_conn *conn = quiche_accept(dcid, dcid_len, odcid, odcid_len,
                                                   (struct sockaddr*)&local_addr, local_addr_len,
                                                   (struct sockaddr*)&peer, peer_len, config);
                if (!conn) { fprintf(stderr, "[server] quiche_accept failed\n"); continue; }

                entry = add_conn(conn, dcid, &peer, peer_len);
                if (!entry) { quiche_conn_free(conn); continue; }

                fprintf(stderr, "[server] new connection (total: %d)\n", conn_count);
            }

            quiche_recv_info ri = {
                .from = (struct sockaddr*)&peer, .from_len = peer_len,
                .to   = (struct sockaddr*)&local_addr, .to_len = local_addr_len,
            };
            ssize_t done = quiche_conn_recv(entry->conn, buf, read_len, &ri);
            if (done < 0) { fprintf(stderr, "[server] recv error: %zd\n", done); continue; }

            if (quiche_conn_is_established(entry->conn))
                process_streams(entry, sock);
        }

        for (int i = 0; i < conn_count; i++)
            flush_egress(sock, conn_table[i].conn);

        for (int i = conn_count - 1; i >= 0; i--) {
            quiche_conn_on_timeout(conn_table[i].conn);
            if (quiche_conn_is_closed(conn_table[i].conn)) {
                fprintf(stderr, "[server] connection closed\n");
                remove_conn(i);
            }
        }
    }

    quiche_config_free(config);
    close(sock);
    return 0;
}
