CC = gcc
CFLAGS ?= -O2 -Wall

ifneq ($(OS),Windows_NT)
ifneq ($(findstring mingw,$(CC)),)
OS = Windows_NT
endif
endif

ifeq ($(OS),Windows_NT)
LDLIBS = -lws2_32 -ldnsapi
EXE = .exe
RES = nsl.res
WINDRES = $(if $(findstring mingw,$(CC)),$(subst gcc,windres,$(CC)),windres)
endif

all: nsl$(EXE)

nsl$(EXE): nslookup.c $(RES)
	$(CC) $(CFLAGS) -s nslookup.c $(RES) -o $@ $(LDLIBS)

nsl.res: nsl.rc res/nsl.ico
	$(WINDRES) $< -O coff -o $@

clean:
	rm -f nsl nsl.exe nsl.res
