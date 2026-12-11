# Makefile - host tests for pure-C modules. Uses system clang. No downloads.
CC ?= cc
CFLAGS ?= -std=c17 -O2 -Wall -Wextra -Werror -pedantic
SRC = src/hash.c src/dns_parser.c src/blocklist_lookup.c src/flash_upload.c
TST = tests/test_host.c
BIN = build/test_host

.PHONY: all test clean

all: test

$(BIN): $(SRC) $(TST) src/hash.h src/dns_parser.h src/blocklist_lookup.h
	@mkdir -p build
	$(CC) $(CFLAGS) -I. $(SRC) $(TST) -o $(BIN)

test: $(BIN)
	./$(BIN)

clean:
	rm -rf build
