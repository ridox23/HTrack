CC ?= cc
PYTHON ?= python3
KDIR ?= /lib/modules/$(shell uname -r)/build
CFLAGS ?= -O2
WARN := -Wall -Wextra -Werror
STD := -std=c11 -D_POSIX_C_SOURCE=200809L

AGENT_SRC := agent/hong_agent.c agent/hong_backend.c agent/hong_tracer.c \
             agent/hong_elf.c agent/hong_sniff.c
AGENT_HDR := include/hongtrace.h include/hongtrace_uapi.h \
             agent/hong_backend.h agent/hong_tracer.h agent/hong_arch.h \
             agent/hong_elf.h agent/hong_sniff.h

.PHONY: all cli agent smoke profile kernel module-check test clean core rt

all: cli agent
cli: out/hongctl
agent: out/hong-agent
smoke: out/device_smoke
profile: out/profile_demo

core: out/ht_core_test
rt: out/rt_test

test: out/queue_test out/profile_test out/ht_core_test out/rt_test out/hong-agent \
      out/tracer_selftest out/hook_target
	./out/queue_test
	./out/profile_test
	./out/ht_core_test
	./out/rt_test
	./out/tracer_selftest
	$(PYTHON) -B -m unittest discover -s tests -v
	$(PYTHON) -B tests/agent_demo_test.py out/hong-agent

out:
	mkdir -p "$@"

out/hongctl: cli/hongctl.c include/hongtrace.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude $< -o $@

out/hong-agent: $(AGENT_SRC) $(AGENT_HDR) | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Iagent -pthread $(AGENT_SRC) -o $@

out/device_smoke: tests/device_smoke.c include/hongtrace.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude $< -o $@

# ABI 2.4 acceptance: batch emit, ring mapping, small-transfer fast path.
out/opt6_device_test: tests/opt6_device_test.c include/hongtrace.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude $< -o $@

out/profile_demo: examples/profile_demo.c include/hongtrace_profile.h include/hongtrace.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude $< -o $@

out/profile_test: tests/profile_test.c include/hongtrace_profile.h include/hongtrace.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude $< -o $@

out/queue_test: tests/queue_test.c driver/hongtrace_queue.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Idriver $< -o $@

# hongcore: transport-independent ring reader (no POSIX, no kernel headers).
out/ht_core_test: tests/ht_core_test.c core/ht_ring.c core/ht_ring.h include/hongtrace_uapi.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Icore \
	    tests/ht_core_test.c core/ht_ring.c -o $@

# rt: AArch64 PC-relative rewriting and the inline-hook stub planner.
out/rt_test: tests/rt_test.c rt/a64.c rt/hook_plan.c rt/a64.h rt/hook_plan.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Irt \
	    tests/rt_test.c rt/a64.c rt/hook_plan.c -o $@

# Inline hook engine, host build (x86_64): compiles the engine and the CLI so
# their warnings are caught here; the engine itself only runs on aarch64.
out/hong-inject: l4_inject/main.c l4_inject/hong_inject.c rt/a64.c rt/hook_plan.c \
                 agent/hong_elf.c l4_inject/hong_inject.h rt/a64.h rt/hook_plan.h \
                 l3_rt/hongrt.h agent/hong_elf.h include/hongtrace.h | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Irt -Il4_inject -Il3_rt -Iagent \
	    l4_inject/main.c l4_inject/hong_inject.c rt/a64.c rt/hook_plan.c agent/hong_elf.c -o $@

out/tracer_selftest: tests/tracer_selftest.c agent/hong_backend.c agent/hong_tracer.c $(AGENT_HDR) | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) -Iinclude -Iagent -pthread \
	    tests/tracer_selftest.c agent/hong_backend.c agent/hong_tracer.c -o $@

out/hook_target: tests/hook_target.c | out
	$(CC) $(CPPFLAGS) $(CFLAGS) $(WARN) $(STD) $< -o $@

kernel:
	$(MAKE) -C "$(KDIR)" M="$(CURDIR)/driver" modules

clean:
	rm -rf out
	@if [ -d "$(KDIR)" ]; then $(MAKE) -C "$(KDIR)" M="$(CURDIR)/driver" clean; fi