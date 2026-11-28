CC     ?= cc
CFLAGS ?= -std=c11 -Wall -Wextra -O2

doorlock: doorlock.c hal_sim.c hal.h
	$(CC) $(CFLAGS) -o $@ doorlock.c hal_sim.c

clean:
	rm -f doorlock

reset:
	rm -f users.dat config.dat access.log sim_sensors.dat

.PHONY: clean reset
