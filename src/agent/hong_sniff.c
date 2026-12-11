// SPDX-License-Identifier: GPL-2.0-only
/* AF_PACKET -> PCAP writer. */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
/*
 * <linux/if_packet.h> is deliberately not included: on glibc it collides with
 * <netpacket/packet.h> (duplicate struct sockaddr_ll / packet_mreq), while on
 * bionic <netpacket/packet.h> already pulls it in. Only PACKET_STATISTICS and
 * the layout of its reply are needed, so the reply is read into an unnamed
 * struct with that layout instead of naming `struct tpacket_stats` - naming it
 * here is what breaks on the side that already has the UAPI header.
 */
#ifndef PACKET_STATISTICS
#define PACKET_STATISTICS 6
#endif
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "hong_sniff.h"

#define PCAP_MAGIC 0xa1b2c3d4u
#define PCAP_SNAPLEN 262144u
#define LINKTYPE_ETHERNET 1u
#define LINKTYPE_RAW 101u
#define ARPHRD_ETHER_TYPE 1 /* /sys/class/net/<if>/type: Ethernet */

struct pcap_file_header {
    uint32_t magic;
    uint16_t major;
    uint16_t minor;
    int32_t thiszone;
    uint32_t sigfigs;
    uint32_t snaplen;
    uint32_t network;
};

struct pcap_record_header {
    uint32_t ts_sec;
    uint32_t ts_usec;
    uint32_t incl_len;
    uint32_t orig_len;
};

static int write_all(int fd, const void *buf, size_t len)
{
    size_t done = 0;

    while (done < len) {
        ssize_t n = write(fd, (const char *)buf + done, len - done);

        if (n < 0) {
            if (errno == EINTR)
                continue;
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* ARPHRD_ETHER (1) -> Ethernet frames; anything else is treated as raw IP. */
static uint32_t link_type(const char *iface)
{
    char path[96], buf[16];
    int fd;
    ssize_t n;

    snprintf(path, sizeof(path), "/sys/class/net/%s/type", iface);
    fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return LINKTYPE_ETHERNET;
    n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n <= 0)
        return LINKTYPE_ETHERNET;
    buf[n] = '\0';
    return atoi(buf) == ARPHRD_ETHER_TYPE ? LINKTYPE_ETHERNET : LINKTYPE_RAW;
}

int hong_sniff_capture(const char *iface, unsigned int seconds, const char *out_path,
                       unsigned int max_packets, struct hong_sniff_result *out)
{
    struct pcap_file_header fh = { .magic = PCAP_MAGIC, .major = 2, .minor = 4,
                                   .snaplen = PCAP_SNAPLEN };
    struct sockaddr_ll addr;
    unsigned int ifindex;
    unsigned char *buf = NULL;
    uint64_t deadline_ms;
    struct timespec mono;
    struct pollfd pfd;
    int fd = -1, sock = -1, rc = -1, header_written = 0;

    if (!iface || !*iface || !out_path || !out) {
        errno = EINVAL;
        return -1;
    }
    if (!seconds)
        seconds = 5;
    if (seconds > 3600)
        seconds = 3600;
    memset(out, 0, sizeof(*out));

    ifindex = if_nametoindex(iface);
    if (!ifindex) {
        errno = ENODEV;
        return -1;
    }

    sock = socket(AF_PACKET, SOCK_RAW | SOCK_CLOEXEC, htons(ETH_P_ALL));
    if (sock < 0)
        return -1;
    memset(&addr, 0, sizeof(addr));
    addr.sll_family = AF_PACKET;
    addr.sll_protocol = htons(ETH_P_ALL);
    addr.sll_ifindex = (int)ifindex;
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) < 0)
        goto out;
    {
        int sz = 4 * 1024 * 1024; /* best effort: a bigger capture ring */
        (void)setsockopt(sock, SOL_SOCKET, SO_RCVBUF, &sz, sizeof(sz));
    }

    buf = malloc(PCAP_SNAPLEN);
    if (!buf) {
        errno = ENOMEM;
        goto out;
    }
    fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0)
        goto out;

    fh.network = link_type(iface);
    /* Deferral trick: the first frame decides the link type. Loopback on Linux
     * reports ARPHRD_LOOPBACK yet delivers Ethernet-framed packets, and rmnet
     * delivers raw IP, so the interface type alone is not trustworthy. */
    header_written = 0;

    /*
     * Use CLOCK_MONOTONIC for the deadline: a wall-clock jump must not extend
     * or shorten a capture, and the remaining-time subtraction must never go
     * negative (a negative poll() timeout means "wait forever").
     */
    clock_gettime(CLOCK_MONOTONIC, &mono);
    deadline_ms = (uint64_t)mono.tv_sec * 1000u + (uint64_t)mono.tv_nsec / 1000000u +
                  (uint64_t)seconds * 1000u;

    pfd.fd = sock;
    pfd.events = POLLIN;
    for (;;) {
        struct timeval now = { 0, 0 };
        struct pcap_record_header rh;
        ssize_t n;
        int wait_ms;
        uint64_t now_ms;

        clock_gettime(CLOCK_MONOTONIC, &mono);
        now_ms = (uint64_t)mono.tv_sec * 1000u + (uint64_t)mono.tv_nsec / 1000000u;
        if (now_ms >= deadline_ms)
            break;
        wait_ms = (deadline_ms - now_ms > 200u) ? 200 : (int)(deadline_ms - now_ms);
        if (poll(&pfd, 1, wait_ms) <= 0)
            continue;
        n = recv(sock, buf, PCAP_SNAPLEN, MSG_DONTWAIT);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN)
                continue;
            break;
        }
        if (n == 0)
            continue;
        if (!header_written) {
            uint8_t first = buf[0];
            uint8_t version = (uint8_t)(first >> 4);

            /* IPv4 (4) / IPv6 (6) at offset 0 means raw IP, otherwise Ethernet. */
            if (version == 4 || version == 6)
                fh.network = LINKTYPE_RAW;
            else
                fh.network = LINKTYPE_ETHERNET;
            if (write_all(fd, &fh, sizeof(fh)) < 0)
                goto out;
            header_written = 1;
        }
        (void)gettimeofday(&now, NULL); /* pcap timestamps are wall-clock */
        memset(&rh, 0, sizeof(rh));
        rh.ts_sec = (uint32_t)now.tv_sec;
        rh.ts_usec = (uint32_t)now.tv_usec;
        rh.incl_len = (uint32_t)n;
        rh.orig_len = (uint32_t)n;
        if (write_all(fd, &rh, sizeof(rh)) < 0 || write_all(fd, buf, (size_t)n) < 0)
            goto out;
        ++out->packets;
        out->bytes += (uint64_t)n;
        if (max_packets && out->packets >= max_packets)
            break;
    }
    rc = 0;
out:
    if (fd >= 0 && !header_written)
        (void)write_all(fd, &fh, sizeof(fh)); /* empty capture: still a valid pcap */
    if (fd >= 0)
        close(fd);
    if (sock >= 0) {
        struct {
            unsigned int tp_packets;
            unsigned int tp_drops;
        } st;
        socklen_t sl = sizeof(st);

        if (getsockopt(sock, SOL_PACKET, PACKET_STATISTICS, &st, &sl) == 0)
            out->dropped = st.tp_drops;
        close(sock);
    }
    free(buf);
    return rc;
}