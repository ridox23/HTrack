// SPDX-License-Identifier: GPL-2.0-only
#ifndef HONG_SNIFF_H
#define HONG_SNIFF_H

#include <stddef.h>
#include <stdint.h>

/*
 * AF_PACKET capture straight into a PCAP file. Android ships no tcpdump and this
 * project does not want a third-party binary on the device, so the agent writes
 * LINKTYPE_ETHERNET or LINKTYPE_RAW depending on the interface type and the
 * existing host/hongnet.py reads the result.
 */
struct hong_sniff_result {
    uint64_t packets;
    uint64_t bytes;
    uint64_t dropped; /* kernel refused: ring full */
};

int hong_sniff_capture(const char *iface, unsigned int seconds, const char *out_path,
                       unsigned int max_packets, struct hong_sniff_result *out);

#endif