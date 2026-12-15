CC      ?= gcc
CFLAGS  ?= -std=c17 -O2 -g -Wall -Wextra -Wpedantic
TESTCC  := $(CC) -std=c17 -O0 -g -fno-omit-frame-pointer -fcf-protection=none -no-pie

PROGS := $(patsubst tests/progs/%.c,tests/bin/%,$(wildcard tests/progs/*.c))

all: dbg

dbg: src/dbg.c
	$(CC) $(CFLAGS) -o $@ $<

tests/bin/%: tests/progs/%.c
	@mkdir -p tests/bin
	$(TESTCC) -o $@ $<

progs: $(PROGS)

test: dbg progs
	@./tests/run_tests.sh

test-update: dbg progs
	@UPDATE=1 ./tests/run_tests.sh

memcheck: dbg progs
	@valgrind --leak-check=full --error-exitcode=1 -q ./dbg tests/bin/fact < tests/cases/break_continue.cmd > /dev/null

clean:
	rm -rf dbg tests/bin

.PHONY: all progs test test-update memcheck clean