/*
 * modifier.c - HW5-1 Exercise 5-1-5
 * UDP Packet Payload Tampering Demonstration
 *
 * Scenario:
 *   This program simulates a Man-in-the-Middle (MitM) attack on unencrypted
 *   UDP traffic. It intercepts a UDP packet arriving on the specified interface
 *   and port, modifies the payload (converts text to uppercase and prepends
 *   "***TAMPERED***: "), and retransmits the modified packet to the original
 *   destination. This demonstrates why encrypting network traffic is critical.
 *
 * Usage: sudo ./modifier <interface> [capture_port]
 * Example: sudo ./modifier eth0 8888
 *   (capture_port = 0 means capture any UDP port)
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <ctype.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#define MAX_PACKET 65536
#define TAMPER_TAG "***TAMPERED***: "

/* ─── Packed struct definitions (same as capture.c) ─────────────────────── */

struct eth_hdr {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t type;
} __attribute__((packed));

struct ip_hdr {
    uint8_t  ihl_ver;
    uint8_t  tos;
    uint16_t tot_len;
    uint16_t id;
    uint16_t frag_off;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t check;
    uint32_t saddr;
    uint32_t daddr;
} __attribute__((packed));

struct udp_hdr {
    uint16_t source;
    uint16_t dest;
    uint16_t len;
    uint16_t check;
} __attribute__((packed));

struct pseudo_hdr {
    uint32_t saddr;
    uint32_t daddr;
    uint8_t  zero;
    uint8_t  protocol;
    uint16_t udp_len;
} __attribute__((packed));

/* ─── Globals ────────────────────────────────────────────────────────────── */

static int  cap_fd  = -1;   /* PF_PACKET socket for capture */
static char g_ifname[IFNAMSIZ];

/* ─── Promiscuous mode / cleanup (same as capture.c) ────────────────────── */

static void restore_flags(void)
{
    if (cap_fd < 0) return;
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, g_ifname, IFNAMSIZ - 1);
    if (ioctl(cap_fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags &= ~IFF_PROMISC;
        ioctl(cap_fd, SIOCSIFFLAGS, &ifr);
    }
    close(cap_fd);
    cap_fd = -1;
    printf("interface flags restored on %s\n", g_ifname);
}

static void sig_handler(int sig)
{
    (void)sig;
    restore_flags();
    exit(0);
}

static int set_promisc(int fd, const char *ifname, int enable)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);
    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) { perror("SIOCGIFFLAGS"); return -1; }
    if (enable) ifr.ifr_flags |= IFF_PROMISC;
    else        ifr.ifr_flags &= ~IFF_PROMISC;
    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) { perror("SIOCSIFFLAGS"); return -1; }
    return 0;
}

/* ─── Checksum helpers ───────────────────────────────────────────────────── */

static uint16_t checksum(const void *data, int len)
{
    const uint16_t *ptr = (const uint16_t *)data;
    uint32_t sum = 0;
    while (len > 1) { sum += *ptr++; len -= 2; }
    if (len) sum += *(const uint8_t *)ptr;
    while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
    return (uint16_t)(~sum);
}

static uint16_t udp_checksum(uint32_t saddr, uint32_t daddr,
                              const struct udp_hdr *udp,
                              const char *payload, int payload_len)
{
    int total = (int)(sizeof(struct pseudo_hdr) +
                      sizeof(struct udp_hdr)    +
                      payload_len);
    char *buf = calloc(1, total);
    if (!buf) return 0;

    struct pseudo_hdr *ph = (struct pseudo_hdr *)buf;
    ph->saddr    = saddr;
    ph->daddr    = daddr;
    ph->zero     = 0;
    ph->protocol = 17;
    ph->udp_len  = udp->len;

    memcpy(buf + sizeof(struct pseudo_hdr), udp, sizeof(struct udp_hdr));
    memcpy(buf + sizeof(struct pseudo_hdr) + sizeof(struct udp_hdr),
           payload, payload_len);

    uint16_t r = checksum(buf, total);
    free(buf);
    return r;
}

/* ─── Helper: print MAC ──────────────────────────────────────────────────── */

static void print_mac(const uint8_t *mac)
{
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* ─── Retransmit modified packet via raw AF_INET socket ─────────────────── */

static int retransmit(const struct ip_hdr *orig_ip,
                      const struct udp_hdr *orig_udp,
                      const char *new_payload, int new_payload_len)
{
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) { perror("raw tx socket"); return -1; }

    int one = 1;
    setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one));

    int pkt_len = (int)(sizeof(struct ip_hdr) +
                        sizeof(struct udp_hdr) +
                        new_payload_len);
    char *pkt = calloc(1, pkt_len);
    if (!pkt) { close(fd); return -1; }

    struct ip_hdr  *ip  = (struct ip_hdr  *)pkt;
    struct udp_hdr *udp = (struct udp_hdr *)(pkt + sizeof(struct ip_hdr));
    char *payload_ptr   =  pkt + sizeof(struct ip_hdr) + sizeof(struct udp_hdr);

    memcpy(payload_ptr, new_payload, new_payload_len);

    /* Build UDP header */
    udp->source = orig_udp->source;
    udp->dest   = orig_udp->dest;
    udp->len    = htons((uint16_t)(sizeof(struct udp_hdr) + new_payload_len));
    udp->check  = 0;

    /* Build IP header (keep original src/dst, re-compute length & checksum) */
    *ip = *orig_ip;
    ip->tot_len = htons((uint16_t)pkt_len);
    ip->check   = 0;
    ip->check   = checksum(ip, sizeof(struct ip_hdr));

    /* UDP checksum */
    udp->check = udp_checksum(ip->saddr, ip->daddr,
                              udp, new_payload, new_payload_len);

    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_port        = orig_udp->dest;
    dst.sin_addr.s_addr = orig_ip->daddr;

    ssize_t sent = sendto(fd, pkt, pkt_len, 0,
                          (struct sockaddr *)&dst, sizeof(dst));

    free(pkt);
    close(fd);
    return (sent < 0) ? -1 : 0;
}

/* ─── Main ───────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    if (argc < 2 || argc > 3) {
        fprintf(stderr, "Usage: sudo %s <interface> [udp_port]\n", argv[0]);
        fprintf(stderr, "  udp_port=0 (default) captures any UDP port\n");
        return 1;
    }

    const char *ifname    = argv[1];
    int         cap_port  = (argc == 3) ? atoi(argv[2]) : 0;

    strncpy(g_ifname, ifname, IFNAMSIZ - 1);

    /* ── Create capture socket ── */
    cap_fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (cap_fd < 0) { perror("socket (need root)"); return 1; }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = (int)if_nametoindex(ifname);
    if (sll.sll_ifindex == 0) {
        fprintf(stderr, "Interface '%s' not found\n", ifname);
        close(cap_fd); return 1;
    }

    if (bind(cap_fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind"); close(cap_fd); return 1;
    }

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);
    atexit(restore_flags);

    if (set_promisc(cap_fd, ifname, 1) < 0) {
        close(cap_fd); cap_fd = -1; return 1;
    }

    printf("=== UDP Packet Modifier ===\n");
    printf("Scenario: UDP Payload Tampering (MitM demonstration)\n");
    printf("Interface : %s\n", ifname);
    printf("Filter    : UDP%s\n",
           cap_port ? "" : " (any port)");
    if (cap_port) printf("Port      : %d\n", cap_port);
    printf("\nWaiting for UDP packets... (Ctrl+C to stop)\n\n");

    uint8_t buf[MAX_PACKET];

    while (1) {
        ssize_t n = recvfrom(cap_fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) { perror("recvfrom"); break; }

        /* ── Parse Ethernet header ── */
        if (n < (ssize_t)sizeof(struct eth_hdr)) continue;
        struct eth_hdr *eth = (struct eth_hdr *)buf;
        if (ntohs(eth->type) != 0x0800) continue;   /* IPv4 only */

        /* ── Parse IP header ── */
        size_t eth_len = sizeof(struct eth_hdr);
        if (n < (ssize_t)(eth_len + sizeof(struct ip_hdr))) continue;
        struct ip_hdr *ip = (struct ip_hdr *)(buf + eth_len);
        if (ip->protocol != 17) continue;            /* UDP only */
        int ihl = (ip->ihl_ver & 0x0F) * 4;

        /* ── Parse UDP header ── */
        size_t udp_offset = eth_len + ihl;
        if (n < (ssize_t)(udp_offset + sizeof(struct udp_hdr))) continue;
        struct udp_hdr *udp = (struct udp_hdr *)(buf + udp_offset);

        /* ── Apply port filter if specified ── */
        if (cap_port && ntohs(udp->dest) != cap_port) continue;

        /* ── Extract original payload ── */
        size_t payload_offset = udp_offset + sizeof(struct udp_hdr);
        int orig_payload_len = ntohs(udp->len) - (int)sizeof(struct udp_hdr);
        if (orig_payload_len <= 0) continue;
        if ((ssize_t)(payload_offset + orig_payload_len) > n)
            orig_payload_len = (int)(n - payload_offset);

        const char *orig_payload = (const char *)(buf + payload_offset);

        /* ── Print original packet info ── */
        struct in_addr src_addr, dst_addr;
        src_addr.s_addr = ip->saddr;
        dst_addr.s_addr = ip->daddr;

        printf("┌─── Packet Intercepted ──────────────────────────────\n");
        printf("│  Src MAC  : ");
        print_mac(eth->src); printf("\n");
        printf("│  Dst MAC  : ");
        print_mac(eth->dst); printf("\n");
        printf("│  Src IP   : %s : %d\n", inet_ntoa(src_addr), ntohs(udp->source));
        printf("│  Dst IP   : %s : %d\n", inet_ntoa(dst_addr), ntohs(udp->dest));
        printf("│  [ORIGINAL PAYLOAD]  (%d bytes)\n", orig_payload_len);
        printf("│  \"%.*s\"\n", orig_payload_len, orig_payload);

        /* ── Modify payload ── */
        /* Step 1: convert to uppercase */
        char *modified = malloc(orig_payload_len + strlen(TAMPER_TAG) + 1);
        if (!modified) { fprintf(stderr, "malloc failed\n"); continue; }

        /* Prepend tamper tag */
        strcpy(modified, TAMPER_TAG);
        int tag_len = (int)strlen(TAMPER_TAG);

        /* Copy and uppercase the original content */
        for (int i = 0; i < orig_payload_len; i++)
            modified[tag_len + i] = (char)toupper((unsigned char)orig_payload[i]);

        int new_payload_len = tag_len + orig_payload_len;
        modified[new_payload_len] = '\0';

        printf("│  [MODIFIED PAYLOAD]  (%d bytes)\n", new_payload_len);
        printf("│  \"%s\"\n", modified);

        /* ── Retransmit modified packet ── */
        int ret = retransmit(ip, udp, modified, new_payload_len);

        if (ret == 0)
            printf("└─── Modified packet retransmitted successfully!\n\n");
        else
            printf("└─── [ERROR] Failed to retransmit modified packet.\n\n");

        free(modified);
        fflush(stdout);
    }

    return 0;
}
