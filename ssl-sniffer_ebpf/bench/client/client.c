// client.c - OpenSSL HTTP/1.1 keep-alive client for the sslsniff benchmark.
//
//   client HOST PORT REQUESTS SIZE [PROXY_HOST PROXY_PORT]
//
// Opens one TLS connection (through an HTTP CONNECT proxy if one is given),
// sends REQUESTS sequential "GET /?n=SIZE" requests on it and reads each
// response in full. Only the request loop is timed, not the handshake.
// If BENCH_KEYLOG is set, the TLS secrets are appended to that file in
// NSS key log format, so Wireshark/tshark can decrypt the capture.
//
// Output (one line): requests size total_s rps mean_us p50_us p99_us

#include <arpa/inet.h>
#include <netdb.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static const char *keylog_path;

static void keylog_cb(const SSL *ssl, const char *line) {
  (void)ssl;
  FILE *f = fopen(keylog_path, "a");
  if (f) {
    fprintf(f, "%s\n", line);
    fclose(f);
  }
}

static double now_us(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return ts.tv_sec * 1e6 + ts.tv_nsec / 1e3;
}

static int cmp_double(const void *a, const void *b) {
  double x = *(const double *)a, y = *(const double *)b;
  return (x > y) - (x < y);
}

static void die(const char *msg) {
  fprintf(stderr, "client: %s\n", msg);
  ERR_print_errors_fp(stderr);
  exit(1);
}

static int dial(const char *host, const char *port) {
  struct addrinfo hints = {.ai_family = AF_UNSPEC, .ai_socktype = SOCK_STREAM}, *res;
  if (getaddrinfo(host, port, &hints, &res) != 0)
    die("getaddrinfo");
  int fd = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
  if (fd < 0 || connect(fd, res->ai_addr, res->ai_addrlen) != 0)
    die("connect");
  freeaddrinfo(res);
  return fd;
}

// HTTP CONNECT through a plain-text proxy (mitmproxy).
static void tunnel(int fd, const char *host, const char *port) {
  char buf[1024];
  int n = snprintf(buf, sizeof(buf), "CONNECT %s:%s HTTP/1.1\r\nHost: %s:%s\r\n\r\n",
                   host, port, host, port);
  if (write(fd, buf, n) != n)
    die("CONNECT write");
  int got = 0;
  while (got < (int)sizeof(buf) - 1) {
    int r = read(fd, buf + got, 1);
    if (r <= 0)
      die("CONNECT read");
    got += r;
    buf[got] = 0;
    if (strstr(buf, "\r\n\r\n"))
      break;
  }
  if (!strstr(buf, " 200"))
    die("CONNECT refused");
}

// Reads one HTTP response (headers + Content-Length body) into buf.
static void read_response(SSL *ssl, char *buf, size_t cap) {
  size_t got = 0;
  char *end = NULL;
  while (!end) {
    int r = SSL_read(ssl, buf + got, cap - got - 1);
    if (r <= 0)
      die("SSL_read (headers)");
    got += r;
    buf[got] = 0;
    end = strstr(buf, "\r\n\r\n");
  }
  char *cl = strcasestr(buf, "content-length:");
  if (!cl)
    die("no Content-Length");
  size_t body = strtoul(cl + 15, NULL, 10);
  size_t total = (end + 4 - buf) + body;
  while (got < total) {
    size_t want = total - got;
    if (want > cap - 1)
      want = cap - 1;
    int r = SSL_read(ssl, buf, want); // body bytes are discarded
    if (r <= 0)
      die("SSL_read (body)");
    got += r;
  }
}

int main(int argc, char **argv) {
  if (argc != 5 && argc != 7) {
    fprintf(stderr, "usage: %s HOST PORT REQUESTS SIZE [PROXY_HOST PROXY_PORT]\n", argv[0]);
    return 2;
  }
  const char *host = argv[1], *port = argv[2];
  int requests = atoi(argv[3]);
  int size = atoi(argv[4]);

  SSL_CTX *ctx = SSL_CTX_new(TLS_client_method());
  if (!ctx)
    die("SSL_CTX_new");
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL); // self-signed / mitmproxy CA
  if ((keylog_path = getenv("BENCH_KEYLOG")))
    SSL_CTX_set_keylog_callback(ctx, keylog_cb);

  int fd = argc == 7 ? dial(argv[5], argv[6]) : dial(host, port);
  if (argc == 7)
    tunnel(fd, host, port);

  SSL *ssl = SSL_new(ctx);
  SSL_set_fd(ssl, fd);
  SSL_set_tlsext_host_name(ssl, "localhost");
  if (SSL_connect(ssl) != 1)
    die("SSL_connect");

  char req[256];
  int reqlen = snprintf(req, sizeof(req),
                        "GET /?n=%d HTTP/1.1\r\nHost: localhost\r\nUser-Agent: bench\r\n\r\n", size);

  static char buf[1 << 17];
  double *lat = malloc(sizeof(double) * requests);
  double start = now_us();
  for (int i = 0; i < requests; i++) {
    double t0 = now_us();
    if (SSL_write(ssl, req, reqlen) != reqlen)
      die("SSL_write");
    read_response(ssl, buf, sizeof(buf));
    lat[i] = now_us() - t0;
  }
  double total = now_us() - start;

  qsort(lat, requests, sizeof(double), cmp_double);
  printf("%d %d %.4f %.1f %.2f %.2f %.2f\n", requests, size, total / 1e6,
         requests / (total / 1e6), total / requests, lat[requests / 2],
         lat[(int)(requests * 0.99)]);

  SSL_shutdown(ssl);
  SSL_free(ssl);
  close(fd);
  SSL_CTX_free(ctx);
  return 0;
}
