CC      ?= gcc
CFLAGS  ?= -std=c17 -O2 -g -Wall -Wextra -Wpedantic

all: dbg

dbg: src/dbg.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -rf dbg tests/bin

.PHONY: all clean