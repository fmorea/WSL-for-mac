# WSL for Mac 0.40 — unified build & verification Makefile
# Builds pure Intel x86_64 binaries matching runtime/bootstrap-build-proof.json.

CC       = /usr/bin/clang
ARCH     ?= x86_64
CFLAGS   := -Wall -Wextra -Wno-unused-parameter -std=gnu11 -O2 -DNDEBUG -DDW_UNICORN_ONLY -arch $(ARCH)
INCLUDES := -Iinclude -Ideps/unicorn/include
BUILD    := build
OBJDIR   := $(BUILD)/obj

ENGINE_SRCS := \
	src/main.c \
	src/meta_strace.c \
	src/base.c \
	src/conv.c \
	src/debug.c \
	src/proc/exec.c \
	src/proc/fork.c \
	src/proc/parallel.c \
	src/proc/blockwait.c \
	src/proc/process.c \
	src/net/net.c \
	src/net/seqcore.c \
	src/net/seqhandoff.c \
	src/net/seqhandoff_test.c \
	src/net/seqbroker_client.c \
	src/ipc/futex.c \
	src/ipc/signal.c \
	src/fs/fs.c \
	src/sys/sys.c \
	src/sys/time.c \
	src/mm/mm.c \
	src/mm/mmap.c \
	src/mm/malloc.c \
	src/proc/ptrace.c \
	src/mm/shm.c \
	src/ipc/sem.c \
	src/ipc/msg.c

ENGINE_OBJS := $(patsubst %.c,$(OBJDIR)/%.o,$(ENGINE_SRCS))

BROKER_SRCS := \
	broker/src/net/seqbroker.c \
	broker/src/net/seqcore.c \
	broker/src/net/seqbroker_main.c \
	broker/src/net/seqbroker_test.c \
	broker/src/net/seqbroker_dynamic_test.c \
	broker/src/net/pipe_atomic_core.c

BROKER_LANES_SRCS := \
	broker-lanes/src/net/seqbroker.c \
	broker-lanes/src/net/seqcore.c \
	broker-lanes/src/net/seqbroker_main.c \
	broker-lanes/src/net/seqbroker_test.c \
	broker-lanes/src/net/seqbroker_dynamic_test.c \
	broker-lanes/src/net/pipe_atomic_core.c

.PHONY: all engine broker broker-lanes hvf vmm-check test clean

all: engine broker broker-lanes hvf

engine: $(BUILD)/wsl-engine

$(OBJDIR)/%.o: %.c
	@mkdir -p $(dir $@)
	$(CC) $(INCLUDES) $(CFLAGS) -c $< -o $@

$(BUILD)/wsl-engine: $(ENGINE_OBJS) deps/lib/libinotify.a
	@mkdir -p $(BUILD)
	$(CC) -arch $(ARCH) $(ENGINE_OBJS) deps/lib/libinotify.a -lsqlite3 -o $@

vmm-check: $(OBJDIR)/lib/vmm.o

broker: $(BUILD)/seq-broker

$(BUILD)/seq-broker: $(BROKER_SRCS)
	@mkdir -p $(BUILD)
	$(CC) -O3 -pthread -arch $(ARCH) $(BROKER_SRCS) -lproc -o $@

broker-lanes: $(BUILD)/seq-broker-lanes

$(BUILD)/seq-broker-lanes: $(BROKER_LANES_SRCS)
	@mkdir -p $(BUILD)
	$(CC) -O3 -pthread -arch $(ARCH) $(BROKER_LANES_SRCS) -lproc -o $@

hvf: $(BUILD)/noah-hvf-036b.dylib

$(BUILD)/noah-hvf-036b.dylib: hvf/noah-hvf-036b.c
	@mkdir -p $(BUILD)
	$(CC) -dynamiclib -O2 -std=gnu11 -arch $(ARCH) $< -framework Hypervisor -o $@

test: all
	@echo "=== Engine selftests ==="
	$(BUILD)/wsl-engine --dw-seqcore-selftest-019b6c1
	$(BUILD)/wsl-engine --dw-seq-handoff-selftest-019f1
	@echo "=== Production broker selftests & wire replay ==="
	env -u DARWIN_WSL_BROKER_THREAD_LANES $(BUILD)/seq-broker --dw-seq-broker-selftest-019f1
	env -u DARWIN_WSL_BROKER_THREAD_LANES $(BUILD)/seq-broker --dw-dynamic-fork-selftest
	python3 broker/wire-replay.py $(BUILD)/seq-broker
	@echo "=== Thread-lanes broker selftests & wire replay ==="
	env -u DARWIN_WSL_BROKER_THREAD_LANES $(BUILD)/seq-broker-lanes --dw-seq-broker-selftest-019f1
	env -u DARWIN_WSL_BROKER_THREAD_LANES $(BUILD)/seq-broker-lanes --dw-dynamic-fork-selftest
	python3 broker-lanes/thread-lanes-test.py $(BUILD)/seq-broker-lanes
	python3 broker-lanes/wire-replay.py $(BUILD)/seq-broker-lanes

clean:
	rm -rf $(BUILD)
