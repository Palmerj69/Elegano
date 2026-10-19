# Host unit tests for seeker_safe (no ESP-IDF needed):  make -C test/host
CC ?= gcc
CFLAGS += -std=c11 -Wall -Wextra -Werror -O1 -g -I../../include

test: test_seeker_safe
	./test_seeker_safe

test_seeker_safe: test_seeker_safe.c ../../seeker_safe.c ../../include/seeker_safe.h
	$(CC) $(CFLAGS) -o $@ test_seeker_safe.c ../../seeker_safe.c

clean:
	rm -f test_seeker_safe

.PHONY: test clean
