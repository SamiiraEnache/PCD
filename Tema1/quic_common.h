#ifndef QUIC_COMMON_H
#define QUIC_COMMON_H

#include "common.h"

#include <quiche.h>
#include <stdbool.h>
#include <inttypes.h>
#include <fcntl.h>
#include <errno.h>
#include <poll.h>
#include <pthread.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netdb.h>
#include <arpa/inet.h>

#define QUIC_IDLE_MS        30000
#define MAX_DATAGRAM_SIZE   1350
#define LOCAL_CONN_ID_LEN   16

static const uint8_t QUIC_ALPN[] = "\x08hw1-quic";
#define QUIC_ALPN_LEN (sizeof(QUIC_ALPN) - 1)

static inline int gen_cid(uint8_t *cid, size_t len) {
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd < 0) { perror("open /dev/urandom"); return -1; }
    ssize_t n = read(fd, cid, len);
    close(fd);
    return (n == (ssize_t)len) ? 0 : -1;
}

static inline int make_nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl(fd, F_SETFL, flags | O_NONBLOCK);
}

static inline void flush_egress(int sock, quiche_conn *conn) {
    static uint8_t out[MAX_DATAGRAM_SIZE];
    quiche_send_info si;
    while (1) {
        ssize_t w = quiche_conn_send(conn, out, sizeof(out), &si);
        if (w == QUICHE_ERR_DONE) break;
        if (w < 0) { fprintf(stderr, "quiche_conn_send: %zd\n", w); return; }
        sendto(sock, out, w, 0, (struct sockaddr*)&si.to, si.to_len);
    }
}

static inline int create_udp_socket(const char *host, const char *port,
                                     struct sockaddr_storage *local_addr,
                                     socklen_t *local_addr_len) {
    struct addrinfo hints = { .ai_family=PF_UNSPEC, .ai_socktype=SOCK_DGRAM, .ai_protocol=IPPROTO_UDP };
    struct addrinfo *res;
    if (getaddrinfo(host, port, &hints, &res) != 0) { perror("getaddrinfo"); return -1; }

    int sock = socket(res->ai_family, SOCK_DGRAM, 0);
    if (sock < 0) { perror("socket"); freeaddrinfo(res); return -1; }

    if (bind(sock, res->ai_addr, res->ai_addrlen) < 0) {
        perror("bind"); close(sock); freeaddrinfo(res); return -1;
    }
    if (make_nonblocking(sock) < 0) {
        perror("fcntl"); close(sock); freeaddrinfo(res); return -1;
    }
    if (local_addr) {
        memcpy(local_addr, res->ai_addr, res->ai_addrlen);
        *local_addr_len = res->ai_addrlen;
    }
    freeaddrinfo(res);
    return sock;
}

static inline quiche_config *create_server_config(const char *cert, const char *key) {
    quiche_config *cfg = quiche_config_new(QUICHE_PROTOCOL_VERSION);
    if (!cfg) return NULL;
    quiche_config_load_cert_chain_from_pem_file(cfg, cert);
    quiche_config_load_priv_key_from_pem_file(cfg, key);
    quiche_config_set_application_protos(cfg, QUIC_ALPN, QUIC_ALPN_LEN);
    quiche_config_set_max_idle_timeout(cfg, QUIC_IDLE_MS);
    quiche_config_set_max_recv_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
    quiche_config_set_max_send_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
    quiche_config_set_initial_max_data(cfg, 2000000000ULL);
    quiche_config_set_initial_max_stream_data_bidi_local(cfg,  1000000000ULL);
    quiche_config_set_initial_max_stream_data_bidi_remote(cfg, 1000000000ULL);
    quiche_config_set_initial_max_streams_bidi(cfg, 16);
    quiche_config_set_cc_algorithm(cfg, QUICHE_CC_RENO);
    return cfg;
}

static inline quiche_config *create_client_config(void) {
    quiche_config *cfg = quiche_config_new(QUICHE_PROTOCOL_VERSION);
    if (!cfg) return NULL;
    quiche_config_set_application_protos(cfg, QUIC_ALPN, QUIC_ALPN_LEN);
    quiche_config_verify_peer(cfg, false);
    quiche_config_set_max_idle_timeout(cfg, QUIC_IDLE_MS);
    quiche_config_set_max_recv_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
    quiche_config_set_max_send_udp_payload_size(cfg, MAX_DATAGRAM_SIZE);
    quiche_config_set_initial_max_data(cfg, 2000000000ULL);
    quiche_config_set_initial_max_stream_data_bidi_local(cfg,  1000000000ULL);
    quiche_config_set_initial_max_stream_data_bidi_remote(cfg, 1000000000ULL);
    quiche_config_set_initial_max_stream_data_uni(cfg, 1000000000ULL);
    quiche_config_set_initial_max_streams_bidi(cfg, 16);
    quiche_config_set_initial_max_streams_uni(cfg, 16);
    quiche_config_set_disable_active_migration(cfg, true);
    return cfg;
}

#endif
