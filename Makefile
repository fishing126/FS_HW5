CC      = gcc
CFLAGS  = -Wall -Wextra -O2 -std=c11

TARGETS = capture sender receiver modifier

.PHONY: all clean

all: $(TARGETS)

capture: capture.c
	$(CC) $(CFLAGS) -o $@ $<

sender: sender.c
	$(CC) $(CFLAGS) -o $@ $<

receiver: receiver.c
	$(CC) $(CFLAGS) -o $@ $<

modifier: modifier.c
	$(CC) $(CFLAGS) -o $@ $<

clean:
	rm -f $(TARGETS)
