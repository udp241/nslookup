CC = gcc
CFLAGS ?= -O2 -Wall

ifeq ($(OS),Windows_NT)
LDLIBS = -lws2_32 -ldnsapi
EXE = .exe
endif

all: nsl$(EXE)

nsl$(EXE): nslookup.c
	$(CC) $(CFLAGS) -s nslookup.c -o $@ $(LDLIBS)

clean:
	rm -f nsl nsl.exe
