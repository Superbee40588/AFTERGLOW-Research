# AFTERGLOW native client - OpenOrbis build.
# UNVERIFIED: no toolchain exists in the development environment yet.
TOOLCHAIN ?= $(OO_PS4_TOOLCHAIN)

CC  := $(TOOLCHAIN)/bin/clang
LD  := $(TOOLCHAIN)/bin/ld.lld
TARGET := afterglow_client

CFLAGS := --target=x86_64-scei-ps4 -D__PROSPERO__ -O2 -Wall -Wextra \
          -I$(TOOLCHAIN)/target/include
LDFLAGS := -m elf_x86_64 -pie --script $(TOOLCHAIN)/share/ps4/linker.x \
           --eh-frame-hdr -L$(TOOLCHAIN)/target/lib
LIBS := -lkernel -lc

all: $(TARGET).elf

$(TARGET).o: afterglow_client.c
	$(CC) $(CFLAGS) -c $< -o $@

$(TARGET).elf: $(TARGET).o
	$(LD) $(LDFLAGS) $(TOOLCHAIN)/target/lib/crt1.o $< $(LIBS) -o $@

clean:
	rm -f $(TARGET).o $(TARGET).elf

.PHONY: all clean
