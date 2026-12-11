obj-m := hongtrace.o
hongtrace-y := hongtrace_main.o hongtrace_mem.o hongtrace_stealth.o

# ABI 2.4 ring mapping is an isolated translation unit: build with
#   make ... M=$PWD/driver RING_MAP=0
# to drop it (and HT_FEATURE_RING_MAP with it) without touching the rest.
RING_MAP ?= 1
ifeq ($(RING_MAP),1)
ccflags-y += -DHT_ENABLE_RING_MAP=1
hongtrace-y += hongtrace_ring.o
endif

ccflags-y += -I$(src)/../include
