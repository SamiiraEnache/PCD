CC       = gcc
CFLAGS   = -Wall -O2
LDFLAGS  = -lpthread

QUICHE_LIB    = quiche-repo/target/release/libquiche.a
QUICHE_HEADER = quiche-repo/quiche/include/quiche.h
QUICHE_CFLAGS = -I quiche-repo/quiche/include
QUICHE_LDFLAGS = $(QUICHE_LIB) -lm -ldl -lpthread

TCP_TARGETS  = tcp_server tcp_client
UDP_TARGETS  = udp_server udp_client
QUIC_TARGETS = quic_server quic_client

all: $(TCP_TARGETS) $(UDP_TARGETS) quic

tcp: $(TCP_TARGETS)
udp: $(UDP_TARGETS)
quic: deps certs $(QUIC_TARGETS)

tcp_server: tcp_server.c common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

tcp_client: tcp_client.c common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

udp_server: udp_server.c common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

udp_client: udp_client.c common.h
	$(CC) $(CFLAGS) -o $@ $< $(LDFLAGS)

quic_server: quic_server.c quic_common.h common.h $(QUICHE_LIB)
	$(CC) $(CFLAGS) $(QUICHE_CFLAGS) -o $@ $< $(QUICHE_LDFLAGS)

quic_client: quic_client.c quic_common.h common.h $(QUICHE_LIB)
	$(CC) $(CFLAGS) $(QUICHE_CFLAGS) -o $@ $< $(QUICHE_LDFLAGS)

# ============================================================================
# quiche dependency
# ============================================================================
deps: $(QUICHE_LIB)

$(QUICHE_LIB): $(QUICHE_HEADER)
	@echo ">>> building quiche (first time takes 2-5 min)..."
	cd quiche-repo && git checkout 0.19.0 2>/dev/null || true
	cd quiche-repo && sed -i 's/serde_with = "3.0.0"/serde_with = "=3.8.3"/' qlog/Cargo.toml 2>/dev/null || true
	cd quiche-repo && cargo update serde_with --precise 3.8.3 2>/dev/null || true
	cd quiche-repo && cargo build --release --features ffi
	@echo ">>> quiche ready"

$(QUICHE_HEADER):
	@command -v cargo >/dev/null 2>&1 || { \
		echo ""; \
		echo "ERROR: cargo not found. Install Rust first:"; \
		echo "  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"; \
		echo "  source ~/.cargo/env"; \
		echo ""; \
		exit 1; \
	}
	@echo ">>> cloning quiche..."
	git clone --recursive https://github.com/cloudflare/quiche.git quiche-repo
	@echo ">>> quiche cloned"

# ============================================================================
# TLS certificate (QUIC requires TLS 1.3)
# ============================================================================
certs: server.cert server.key

server.cert server.key:
	@echo ">>> generating self-signed certificate..."
	openssl req -nodes -new -x509 -keyout server.key -out server.cert \
		-subj "/CN=localhost" -days 365 2>/dev/null
	@echo ">>> done: server.cert / server.key"

# ============================================================================
clean:
	rm -f $(TCP_TARGETS) $(UDP_TARGETS) $(QUIC_TARGETS) server.cert server.key

distclean: clean
	rm -rf quiche-repo

.PHONY: all tcp udp quic deps certs clean distclean
