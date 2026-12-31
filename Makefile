CC ?= cc
CFLAGS ?= -O3 -Wall -Wextra -Wpedantic

.PHONY: all clean

all: staticd

staticd: staticd.c
	$(CC) $(CFLAGS) -std=c11 -o $@ $<

clean:
	rm -f staticd
