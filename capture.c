/*
 * capture.c - HW5-1 Packet Capture & Analyze
 * Usage: sudo ./capture <mode1|mode2|mode3> <interface>
 *
 * mode1: Capture 200 packets and print protocol statistics
 * mode2: Capture 5 UDP packets whose dst IP belongs to the selected interface
 * mode3: Capture 5 TCP packets where neither src nor dst IP is local
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <net/if.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <linux/if_ether.h>

#define MAX_PACKET     65536
#define MAX_LOCAL_IPS  16

/* ─── Packed struct definitions ──────────────────────────────────────────── */

struct eth_hdr {
    uint8_t  dst[6];
    uint8_t  src[6];
    uint16_t type;          /* EtherType (network byte order) */
} __attribute__((packed));

struct ip_hdr {
    uint8_t  ihl_ver;       /* version(4b) + IHL(4b) */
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

struct tcp_hdr {
    uint16_t source;
    uint16_t dest;
    uint32_t seq;
    uint32_t ack_seq;
    uint8_t  data_off;      /* data offset (4b) + reserved (4b) */
    uint8_t  flags;
    uint16_t window;
    uint16_t check;
    uint16_t urg_ptr;
} __attribute__((packed));

struct udp_hdr {
    uint16_t source;
    uint16_t dest;
    uint16_t len;
    uint16_t check;
} __attribute__((packed));

/* ─── Globals ────────────────────────────────────────────────────────────── */

static int  raw_fd   = -1;
static char g_ifname[IFNAMSIZ];

/* ─── Helper: restore promiscuous mode and close socket ──────────────────── */

static void restore_flags(void)
{
    if (raw_fd < 0) return;

    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, g_ifname, IFNAMSIZ - 1);

    if (ioctl(raw_fd, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags &= ~IFF_PROMISC;
        ioctl(raw_fd, SIOCSIFFLAGS, &ifr);
    }
    close(raw_fd);
    raw_fd = -1;
    printf("interface flags restored on %s\n", g_ifname);
}

static void sig_handler(int sig)
{
    (void)sig;
    restore_flags();
    exit(0);
}

/* ─── Helper: enable/disable promiscuous mode ────────────────────────────── */

static int set_promisc(int fd, const char *ifname, int enable)
{
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, ifname, IFNAMSIZ - 1);

    if (ioctl(fd, SIOCGIFFLAGS, &ifr) < 0) {
        perror("ioctl SIOCGIFFLAGS");
        return -1;
    }

    if (enable)
        ifr.ifr_flags |= IFF_PROMISC;
    else
        ifr.ifr_flags &= ~IFF_PROMISC;

    if (ioctl(fd, SIOCSIFFLAGS, &ifr) < 0) {
        perror("ioctl SIOCSIFFLAGS");
        return -1;
    }
    return 0;
}

/* ─── Helper: get all IPv4 addresses of a specific interface ─────────────── */

static int get_local_ips(const char *ifname, uint32_t *ips, int max)
{
    struct ifaddrs *ifap, *ifa;
    int count = 0;

    if (getifaddrs(&ifap) != 0) return 0;

    for (ifa = ifap; ifa && count < max; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr)                                  continue;
        if (ifa->ifa_addr->sa_family != AF_INET)             continue;
        if (strcmp(ifa->ifa_name, ifname) != 0)              continue;

        struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
        ips[count++] = sa->sin_addr.s_addr;
    }

    freeifaddrs(ifap);
    return count;
}

/* ─── Helper: check whether an IP belongs to the interface ──────────────── */

static int is_local_ip(uint32_t ip, uint32_t *local_ips, int n)
{
    for (int i = 0; i < n; i++)
        if (ip == local_ips[i]) return 1;
    return 0;
}

/* ─── Helper: print a 6-byte MAC address ────────────────────────────────── */

static void print_mac(const uint8_t *mac)
{
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* ─── Helper: print a 32-bit IPv4 address (network byte order) ───────────── */

static void print_ip(uint32_t ip)
{
    struct in_addr a;
    a.s_addr = ip;
    printf("%s", inet_ntoa(a));
}

/* ─── Create and bind a raw PF_PACKET socket to an interface ─────────────── */

static int setup_socket(const char *ifname)
{
    int fd = socket(PF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) { perror("socket"); return -1; }

    struct sockaddr_ll sll;
    memset(&sll, 0, sizeof(sll));
    sll.sll_family   = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex  = (int)if_nametoindex(ifname);

    if (sll.sll_ifindex == 0) {
        fprintf(stderr, "Interface '%s' not found\n", ifname);
        close(fd);
        return -1;
    }

    if (bind(fd, (struct sockaddr *)&sll, sizeof(sll)) < 0) {
        perror("bind"); close(fd); return -1;
    }

    return fd;
}

/* ════════════════════════════════════════════════════════════════════════════
 * MODE 1 – Capture 200 packets and print statistics
 * ════════════════════════════════════════════════════════════════════════════ */

static void mode1(int fd, uint32_t *local_ips, int n_ips)
{
    (void)local_ips; (void)n_ips;   /* not needed for mode1 */

    uint8_t buf[MAX_PACKET];
    int total = 0;

    /* Ethernet layer counters */
    int eth_ipv4 = 0, eth_arp = 0, eth_rarp = 0, eth_others = 0;
    /* IPv4 protocol counters */
    int ip_tcp = 0, ip_udp = 0, ip_icmp = 0, ip_igmp = 0, ip_others = 0;

    printf("\nCapturing 200 packets, please wait...\n");

    while (total < 200) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) { perror("recvfrom"); break; }
        if (n < (ssize_t)sizeof(struct eth_hdr)) continue;

        struct eth_hdr *eth = (struct eth_hdr *)buf;
        uint16_t etype = ntohs(eth->type);
        total++;

        if (etype == 0x0800) {                /* IPv4 */
            eth_ipv4++;
            size_t min_len = sizeof(struct eth_hdr) + sizeof(struct ip_hdr);
            if ((size_t)n >= min_len) {
                struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct eth_hdr));
                switch (ip->protocol) {
                    case  6: ip_tcp++;    break;
                    case 17: ip_udp++;    break;
                    case  1: ip_icmp++;   break;
                    case  2: ip_igmp++;   break;
                    default: ip_others++; break;
                }
            }
        } else if (etype == 0x0806) {         /* ARP  */
            eth_arp++;
        } else if (etype == 0x8035) {         /* RARP */
            eth_rarp++;
        } else {
            eth_others++;
        }
    }

    printf("\n----- statistics -----\n");
    printf("Total captured packets : %d\n\n", total);

    printf("[Ethernet layer]\n");
    printf("IPv4        : %d\n", eth_ipv4);
    printf("ARP         : %d\n", eth_arp);
    printf("RARP        : %d\n", eth_rarp);
    printf("Others      : %d\n", eth_others);

    printf("\n[IPv4 protocol]\n");
    printf("TCP         : %d\n", ip_tcp);
    printf("UDP         : %d\n", ip_udp);
    printf("ICMP        : %d\n", ip_icmp);
    printf("IGMP        : %d\n", ip_igmp);
    printf("Others      : %d\n", ip_others);
    printf("----- finish -----\n");
}

/* ════════════════════════════════════════════════════════════════════════════
 * MODE 2 – Capture 5 UDP packets whose destination IP is the local interface
 * ════════════════════════════════════════════════════════════════════════════ */

static void mode2(int fd, uint32_t *local_ips, int n_ips)
{
    uint8_t buf[MAX_PACKET];
    int count = 0;

    printf("\nWaiting for UDP packets destined to local IP...\n");
    printf("----- packets captured -----\n");

    while (count < 5) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) { perror("recvfrom"); break; }

        /* Need at least Ethernet + IP + UDP headers */
        if (n < (ssize_t)(sizeof(struct eth_hdr) +
                          sizeof(struct ip_hdr)  +
                          sizeof(struct udp_hdr))) continue;

        struct eth_hdr *eth = (struct eth_hdr *)buf;
        if (ntohs(eth->type) != 0x0800) continue;   /* must be IPv4 */

        struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct eth_hdr));
        int ihl = (ip->ihl_ver & 0x0F) * 4;         /* IP header length in bytes */

        if (ip->protocol != 17) continue;            /* must be UDP */
        if (!is_local_ip(ip->daddr, local_ips, n_ips)) continue; /* dst must be us */

        struct udp_hdr *udp = (struct udp_hdr *)(buf + sizeof(struct eth_hdr) + ihl);

        count++;
        printf("packet %d:\n", count);
        printf("Source MAC address: ");       print_mac(eth->src); printf("\n");
        printf("Destination MAC address: ");  print_mac(eth->dst); printf("\n");
        printf("IP->protocol = UDP\n");
        printf("IP->src_ip   = "); print_ip(ip->saddr); printf("\n");
        printf("IP->dst_ip   = "); print_ip(ip->daddr); printf("\n");
        printf("Src_port     = %d\n", ntohs(udp->source));
        printf("Dst_port     = %d\n", ntohs(udp->dest));
        printf("\n");
    }

    printf("----- finish -----\n");
}

/* ════════════════════════════════════════════════════════════════════════════
 * MODE 3 – Capture 5 TCP packets where NEITHER src NOR dst is local
 * ════════════════════════════════════════════════════════════════════════════ */

static void mode3(int fd, uint32_t *local_ips, int n_ips)
{
    uint8_t buf[MAX_PACKET];
    int count = 0;

    printf("\nWaiting for TCP packets (src & dst both non-local)...\n");
    printf("----- packets captured -----\n");

    while (count < 5) {
        ssize_t n = recvfrom(fd, buf, sizeof(buf), 0, NULL, NULL);
        if (n < 0) { perror("recvfrom"); break; }

        if (n < (ssize_t)(sizeof(struct eth_hdr) +
                          sizeof(struct ip_hdr)  +
                          sizeof(struct tcp_hdr))) continue;

        struct eth_hdr *eth = (struct eth_hdr *)buf;
        if (ntohs(eth->type) != 0x0800) continue;   /* must be IPv4 */

        struct ip_hdr *ip = (struct ip_hdr *)(buf + sizeof(struct eth_hdr));
        int ihl = (ip->ihl_ver & 0x0F) * 4;

        if (ip->protocol != 6)  continue;            /* must be TCP */
        if (is_local_ip(ip->saddr, local_ips, n_ips)) continue; /* src must NOT be us */
        if (is_local_ip(ip->daddr, local_ips, n_ips)) continue; /* dst must NOT be us */

        struct tcp_hdr *tcp = (struct tcp_hdr *)(buf + sizeof(struct eth_hdr) + ihl);

        count++;
        printf("packet %d:\n", count);
        printf("Source MAC address: ");       print_mac(eth->src); printf("\n");
        printf("Destination MAC address: ");  print_mac(eth->dst); printf("\n");
        printf("IP->protocol = TCP\n");
        printf("IP->src_ip   = "); print_ip(ip->saddr); printf("\n");
        printf("IP->dst_ip   = "); print_ip(ip->daddr); printf("\n");
        printf("Src_port     = %d\n", ntohs(tcp->source));
        printf("Dst_port     = %d\n", ntohs(tcp->dest));
        printf("\n");
    }

    printf("----- finish -----\n");
}

/* ════════════════════════════════════════════════════════════════════════════
 * MAIN
 * ════════════════════════════════════════════════════════════════════════════ */

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <mode1|mode2|mode3> <interface>\n", argv[0]);
        return 1;
    }

    const char *mode   = argv[1];
    const char *ifname = argv[2];
    strncpy(g_ifname, ifname, IFNAMSIZ - 1);

    /* ── Print all non-loopback IPv4 addresses ── */
    printf("My current non-loopback IPv4 address(es):\n");
    {
        struct ifaddrs *ifap, *ifa;
        if (getifaddrs(&ifap) == 0) {
            for (ifa = ifap; ifa; ifa = ifa->ifa_next) {
                if (!ifa->ifa_addr) continue;
                if (ifa->ifa_addr->sa_family != AF_INET) continue;
                if (ifa->ifa_flags & IFF_LOOPBACK) continue;
                struct sockaddr_in *sa = (struct sockaddr_in *)ifa->ifa_addr;
                printf("  %s\n", inet_ntoa(sa->sin_addr));
            }
            freeifaddrs(ifap);
        }
    }
    printf("bind to interface: %s\n", ifname);

    /* ── Collect local IPs of the selected interface ── */
    uint32_t local_ips[MAX_LOCAL_IPS];
    int n_ips = get_local_ips(ifname, local_ips, MAX_LOCAL_IPS);

    /* ── Create raw socket ── */
    raw_fd = setup_socket(ifname);
    if (raw_fd < 0) return 1;

    /* ── Register cleanup handlers ── */
    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);
    atexit(restore_flags);

    /* ── Enable promiscuous mode ── */
    if (set_promisc(raw_fd, ifname, 1) < 0) {
        close(raw_fd); raw_fd = -1;
        return 1;
    }

    /* ── Dispatch to the requested mode ── */
    if (strcmp(mode, "mode1") == 0) {
        mode1(raw_fd, local_ips, n_ips);
    } else if (strcmp(mode, "mode2") == 0) {
        mode2(raw_fd, local_ips, n_ips);
    } else if (strcmp(mode, "mode3") == 0) {
        mode3(raw_fd, local_ips, n_ips);
    } else {
        fprintf(stderr, "Unknown mode: %s\n", mode);
        return 1;
    }

    return 0;   /* atexit will call restore_flags */
}
