/*
 * sender.c - HW5-1 Exercise 5-1-4
 * IP Spoof Sender using Raw Sockets
 *
 * Constructs IP + UDP headers manually and sends a packet with
 * a FAKE source IP and source port to demonstrate IP Spoofing.
 *
 * Usage: sudo ./sender <dst_ip> <dst_port>
 * Example: sudo ./sender 192.168.1.100 9999
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ─── Fake (spoofed) source IP and port ─────────────────────────────────── */
#define FAKE_SRC_IP    "1.2.3.4"
#define FAKE_SRC_PORT  11111
#define MESSAGE        "Hello! I am a spoofed packet. You cannot trust my source IP!"

/* ─── Packed struct definitions ──────────────────────────────────────────── */

struct ip_hdr {
    uint8_t  ihl_ver;       /* version(4b) | IHL(4b)  */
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

/* Pseudo-header used for UDP checksum calculation */
struct pseudo_hdr {
    uint32_t saddr;
    uint32_t daddr;
    uint8_t  zero;
    uint8_t  protocol;
    uint16_t udp_len;
} __attribute__((packed));

/* ─── Generic one's-complement checksum ─────────────────────────────────── */

static uint16_t checksum(const void *data, int len)
{
    const uint16_t *ptr = (const uint16_t *)data;
    uint32_t sum = 0;

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len)
        sum += *(const uint8_t *)ptr;

    while (sum >> 16)
        sum = (sum & 0xFFFF) + (sum >> 16);

    return (uint16_t)(~sum);
}

/* ─── UDP checksum (uses pseudo-header + UDP header + payload) ───────────── */

static uint16_t udp_checksum(const struct ip_hdr  *ip,
                              const struct udp_hdr *udp,
                              const char           *payload,
                              int                   payload_len)
{
    int total = (int)(sizeof(struct pseudo_hdr) +
                      sizeof(struct udp_hdr)    +
                      payload_len);

    char *buf = calloc(1, total);
    if (!buf) return 0;

    struct pseudo_hdr *ph = (struct pseudo_hdr *)buf;
    ph->saddr    = ip->saddr;
    ph->daddr    = ip->daddr;
    ph->zero     = 0;
    ph->protocol = 17;  /* UDP */
    ph->udp_len  = udp->len;

    memcpy(buf + sizeof(struct pseudo_hdr),
           udp, sizeof(struct udp_hdr));
    memcpy(buf + sizeof(struct pseudo_hdr) + sizeof(struct udp_hdr),
           payload, payload_len);

    uint16_t result = checksum(buf, total);
    free(buf);
    return result;
}

/* ─── Main ───────────────────────────────────────────────────────────────── */

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "Usage: sudo %s <dst_ip> <dst_port>\n", argv[0]);
        fprintf(stderr, "Example: sudo %s 192.168.1.100 9999\n", argv[0]);
        return 1;
    }

    const char *dst_ip_str = argv[1];
    int         dst_port   = atoi(argv[2]);
    const char *message    = MESSAGE;
    int         msg_len    = (int)strlen(message);

    /* ── Create raw socket with AF_INET (Layer 3) ── */
    int fd = socket(AF_INET, SOCK_RAW, IPPROTO_RAW);
    if (fd < 0) {
        perror("socket (need root)");
        return 1;
    }

    /* ── Tell kernel we are providing the IP header ourselves ── */
    int one = 1;
    if (setsockopt(fd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
        perror("setsockopt IP_HDRINCL");
        close(fd);
        return 1;
    }

    /* ── Allocate packet buffer: IP header + UDP header + payload ── */
    int pkt_len = (int)(sizeof(struct ip_hdr) +
                        sizeof(struct udp_hdr) +
                        msg_len);
    char *pkt = calloc(1, pkt_len);
    if (!pkt) { perror("calloc"); close(fd); return 1; }

    struct ip_hdr  *ip      = (struct ip_hdr  *)pkt;
    struct udp_hdr *udp     = (struct udp_hdr *)(pkt + sizeof(struct ip_hdr));
    char           *payload =  pkt + sizeof(struct ip_hdr) + sizeof(struct udp_hdr);

    /* ── Fill payload ── */
    memcpy(payload, message, msg_len);

    /* ── Fill UDP header ── */
    udp->source = htons(FAKE_SRC_PORT);
    udp->dest   = htons(dst_port);
    udp->len    = htons((uint16_t)(sizeof(struct udp_hdr) + msg_len));
    udp->check  = 0;    /* will be computed after IP header is ready */

    /* ── Fill IP header ── */
    ip->ihl_ver  = (4 << 4) | 5;       /* IPv4, IHL = 5 (20 bytes) */
    ip->tos      = 0;
    ip->tot_len  = htons((uint16_t)pkt_len);
    ip->id       = htons(0xABCD);
    ip->frag_off = 0;
    ip->ttl      = 64;
    ip->protocol = 17;                  /* UDP */
    ip->check    = 0;                   /* kernel will recalculate, but set anyway */
    ip->saddr    = inet_addr(FAKE_SRC_IP);
    ip->daddr    = inet_addr(dst_ip_str);
    ip->check    = checksum(ip, sizeof(struct ip_hdr));

    /* ── Calculate UDP checksum ── */
    udp->check = udp_checksum(ip, udp, message, msg_len);

    /* ── Set destination address for sendto() ── */
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family      = AF_INET;
    dst.sin_port        = htons(dst_port);
    dst.sin_addr.s_addr = inet_addr(dst_ip_str);

    /* ── Send the forged packet ── */
    ssize_t sent = sendto(fd, pkt, pkt_len, 0,
                          (struct sockaddr *)&dst, sizeof(dst));
    if (sent < 0) {
        perror("sendto");
    } else {
        printf("=== IP Spoof Sender ===\n");
        printf("Packet sent successfully!\n\n");
        printf("[IP Header]\n");
        printf("  Spoofed Source IP   : %s\n", FAKE_SRC_IP);
        printf("  Destination IP      : %s\n", dst_ip_str);
        printf("  Protocol            : UDP\n");
        printf("  TTL                 : 64\n");
        printf("\n[UDP Header]\n");
        printf("  Spoofed Source Port : %d\n", FAKE_SRC_PORT);
        printf("  Destination Port    : %d\n", dst_port);
        printf("\n[Payload]\n");
        printf("  Message             : %s\n", message);
        printf("\nThe receiver will see source IP=%s and source port=%d\n",
               FAKE_SRC_IP, FAKE_SRC_PORT);
    }

    free(pkt);
    close(fd);
    return 0;
}
