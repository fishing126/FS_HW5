/*
 * receiver.c - HW5-1 Exercise 5-1-4
 * UDP Receiver for IP Spoof demonstration
 *
 * Usage: ./receiver <bind_ip> <port>
 * Example: ./receiver 192.168.1.100 9999
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <stdint.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

static int server_fd = -1;

static void sig_handler(int sig)
{
    (void)sig;
    if (server_fd >= 0) close(server_fd);
    printf("\nReceiver stopped.\n");
    exit(0);
}

int main(int argc, char *argv[])
{
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <bind_ip> <port>\n", argv[0]);
        fprintf(stderr, "Example: %s 0.0.0.0 9999\n", argv[0]);
        return 1;
    }

    const char *bind_ip = argv[1];
    int port = atoi(argv[2]);

    /* ── Create UDP socket ── */
    server_fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (server_fd < 0) { perror("socket"); return 1; }

    int opt = 1;
    setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    /* ── Bind to IP:port ── */
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family      = AF_INET;
    addr.sin_port        = htons(port);
    addr.sin_addr.s_addr = inet_addr(bind_ip);

    if (bind(server_fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind"); close(server_fd); return 1;
    }

    signal(SIGINT,  sig_handler);
    signal(SIGTERM, sig_handler);

    printf("=== UDP Receiver ===\n");
    printf("Listening on %s:%d\n", bind_ip, port);
    printf("Waiting for messages... (Ctrl+C to stop)\n\n");

    int msg_count = 0;

    while (1) {
        char buf[4096];
        struct sockaddr_in src;
        socklen_t srclen = sizeof(src);

        ssize_t n = recvfrom(server_fd, buf, sizeof(buf) - 1, 0,
                             (struct sockaddr *)&src, &srclen);
        if (n < 0) { perror("recvfrom"); break; }

        buf[n] = '\0';
        msg_count++;

        printf("--- Message #%d received ---\n", msg_count);
        printf("Source IP   : %s\n", inet_ntoa(src.sin_addr));
        printf("Source Port : %d\n", ntohs(src.sin_port));
        printf("Length      : %zd bytes\n", n);
        printf("Content     : %s\n\n", buf);
        fflush(stdout);
    }

    close(server_fd);
    return 0;
}
