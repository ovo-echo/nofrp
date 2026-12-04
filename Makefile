# NoFRP - transparent IP level tunnel over a single public IPv4 address
#
# Targets: all, nofrp_server, nofrp_client, test, install, clean, distclean

CC      ?= cc
CFLAGS  ?= -O2 -g
CFLAGS  += -std=c11 -D_GNU_SOURCE -Iinclude -Wall -Wextra \
           -Wno-unused-parameter -Wno-sign-compare -Wno-format-truncation \
           -Wno-deprecated-declarations
LDFLAGS +=
LDLIBS  += -lssl -lcrypto -lnetfilter_queue -lnfnetlink -lpthread

PREFIX  ?= /usr/local
BINDIR  ?= $(PREFIX)/bin
CONFDIR ?= $(PREFIX)/etc/nofrp

COMMON_SRC = \
	src/common/log.c \
	src/common/util.c \
	src/common/config.c \
	src/common/crypto.c \
	src/common/protocol.c \
	src/common/ipcmd.c \
	src/common/netns.c \
	src/common/tun.c \
	src/common/queue.c \
	src/common/transport.c \
	src/common/tunnel.c \
	src/common/sysctl.c \
	src/common/envcheck.c

COMMON_OBJ = $(COMMON_SRC:.c=.o)
SERVER_OBJ = src/server/main.o src/server/server.o
CLIENT_OBJ = src/client/main.o src/client/client.o

all: nofrp_server nofrp_client

nofrp_server: $(SERVER_OBJ) $(COMMON_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

nofrp_client: $(CLIENT_OBJ) $(COMMON_OBJ)
	$(CC) $(LDFLAGS) -o $@ $^ $(LDLIBS)

%.o: %.c
	$(CC) $(CFLAGS) -MMD -MP -c $< -o $@

-include $(COMMON_OBJ:.o=.d) $(SERVER_OBJ:.o=.d) $(CLIENT_OBJ:.o=.d)

tests/unit/test_units: tests/unit/test_units.c $(COMMON_OBJ)
	$(CC) $(CFLAGS) -o $@ $^ $(LDLIBS)

tests/integration/tools/bench: tests/integration/tools/bench.c
	$(CC) $(CFLAGS) -o $@ $^

test: tests/unit/test_units nofrp_server nofrp_client
	./tests/unit/test_units
	@echo "unit tests passed"

install: all
	install -d $(DESTDIR)$(BINDIR)
	install -m 0755 nofrp_server nofrp_client $(DESTDIR)$(BINDIR)
	install -d $(DESTDIR)$(CONFDIR)
	install -m 0644 configs/server.example.conf configs/client.example.conf $(DESTDIR)$(CONFDIR)

clean:
	rm -f $(COMMON_OBJ) $(SERVER_OBJ) $(CLIENT_OBJ) $(COMMON_OBJ:.o=.d) \
	      $(SERVER_OBJ:.o=.d) $(CLIENT_OBJ:.o=.d) \
	      nofrp_server nofrp_client tests/unit/test_units tests/integration/tools/bench

distclean: clean
	rm -rf /run/nofrp

.PHONY: all test install clean distclean
