// ProxyMenu.m — dylib menu proxy độc lập cho ứng dụng được tiêm (iOS, arm64)
//
// Tính năng:
//  - Nút nổi 🌐 (kéo thả được) -> mở menu nhập proxy, hiện trạng thái realtime
//  - Hỗ trợ HTTP (CONNECT) và SOCKS5, có user/pass
//  - Nhập nhanh: http://user:pass@host:port | socks5://host:port | host:port | host:port:user:pass
//  - Nút: Lưu & Bật / Tắt proxy / Kiểm tra / Cắt mạng (Khôi phục mạng)
//  - Kill switch: proxy lỗi -> tự động cắt mạng của app (kết nối cũ bị đóng, kết nối mới bị chặn),
//    proxy sống lại -> tự khôi phục. Không bao giờ tự động rơi về kết nối trực tiếp.
//  - Tùy chọn chặn UDP khi bật proxy (tránh lộ IP qua QUIC/UDP)
//
// Cơ chế:
//  1. Hook connect()/connectx()/getaddrinfo()/close() bằng fishhook:
//     TCP ra ngoài được bọc qua proxy (handshake đồng bộ ngay trên socket của app).
//     getaddrinfo trả IP giả 198.18.x.x -> khi connect đổi lại thành hostname gửi cho proxy (không rò DNS).
//  2. Một SOCKS5 server cục bộ (127.0.0.1) nằm trong app, NSURLSession được trỏ vào đó
//     (swizzle connectionProxyDictionary) để đi qua proxy kể cả khi hook mức socket không với tới.
//  3. Health check mỗi 5 giây: tạo tunnel thử qua proxy -> trạng thái + độ trễ.
//
// Build: xem Makefile (Theos) hoặc lệnh clang trong hướng dẫn. Cần thêm fishhook.c / fishhook.h.

#import <UIKit/UIKit.h>
#import <objc/runtime.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <sys/time.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <netdb.h>
#include <poll.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <dlfcn.h>
#include <stdatomic.h>
#include <time.h>
#include "fishhook.h"

#define PX_MAXFD 65536

enum { PX_HTTP = 0, PX_SOCKS5 = 1 };
enum { PX_OFF = 0, PX_CHECKING = 1, PX_OK = 2, PX_FAIL = 3 };

typedef struct {
    int  type;
    char host[256];
    int  port;
    char user[256];
    char pass[256];
} PXCfg;

#pragma mark - Trạng thái toàn cục

static PXCfg gCfg;
static pthread_mutex_t gLock = PTHREAD_MUTEX_INITIALIZER;     // bảo vệ gCfg
static pthread_mutex_t gMapLock = PTHREAD_MUTEX_INITIALIZER;  // bảo vệ bảng DNS giả

static atomic_bool g_enabled, g_kill, g_blocked, g_autoBlocked, g_blockUDP;
static atomic_int  g_state, g_latency, g_fail;
static atomic_llong g_lastCheck;
static atomic_uchar gTracked[PX_MAXFD];
static int gLocalPort = 0;
static dispatch_queue_t gHQ;

static NSMutableDictionary<NSString *, NSNumber *> *gHostIdx;
static NSMutableArray<NSString *> *gIdxHost;

static int (*orig_connect)(int, const struct sockaddr *, socklen_t);
static int (*orig_connectx)(int, const sa_endpoints_t *, sae_associd_t, unsigned int,
                            const struct iovec *, unsigned int, size_t *, sae_connid_t *);
static int (*orig_getaddrinfo)(const char *, const char *, const struct addrinfo *, struct addrinfo **);
static int (*orig_close)(int);

static void cfg_get(PXCfg *c) { pthread_mutex_lock(&gLock); *c = gCfg; pthread_mutex_unlock(&gLock); }

#pragma mark - Tiện ích socket

static int rd(int fd, void *b, size_t n) {
    size_t g = 0;
    while (g < n) {
        ssize_t r = recv(fd, (char *)b + g, n - g, 0);
        if (r < 0 && errno == EINTR) continue;
        if (r <= 0) return -1;
        g += (size_t)r;
    }
    return 0;
}

static int wr(int fd, const void *b, size_t n) {
    size_t s = 0;
    while (s < n) {
        ssize_t w = send(fd, (const char *)b + s, n - s, 0);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) return -1;
        s += (size_t)w;
    }
    return 0;
}

static void track(int fd) { if (fd >= 0 && fd < PX_MAXFD) atomic_store(&gTracked[fd], 1); }

static void kill_tracked(void) {
    for (int i = 3; i < PX_MAXFD; i++)
        if (atomic_exchange(&gTracked[i], 0)) shutdown(i, SHUT_RDWR);
}

static void spawn(void *(*fn)(void *), void *arg) {
    pthread_t t; pthread_attr_t at;
    pthread_attr_init(&at);
    pthread_attr_setdetachstate(&at, PTHREAD_CREATE_DETACHED);
    pthread_attr_setstacksize(&at, 256 * 1024);
    pthread_create(&t, &at, fn, arg);
    pthread_attr_destroy(&at);
}

// connect có timeout, kết thúc ở chế độ blocking. Dùng connect gốc (không qua hook).
static int connect_timeout(int fd, const struct sockaddr *sa, socklen_t sl, int ms) {
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int ok = -1;
    if (orig_connect(fd, sa, sl) == 0) ok = 0;
    else if (errno == EINPROGRESS) {
        struct pollfd p = { fd, POLLOUT, 0 };
        if (poll(&p, 1, ms) > 0) {
            int e = 0; socklen_t el = sizeof e;
            getsockopt(fd, SOL_SOCKET, SO_ERROR, &e, &el);
            if (e == 0) ok = 0; else errno = e;
        } else errno = ETIMEDOUT;
    }
    fcntl(fd, F_SETFL, fl & ~O_NONBLOCK);
    return ok;
}

static int is_local_sa(const struct sockaddr *a) {
    if (a->sa_family == AF_INET) {
        const uint8_t *b = (const uint8_t *)&((const struct sockaddr_in *)a)->sin_addr;
        return b[0] == 127 || b[0] == 10 || b[0] == 0 || (b[0] == 192 && b[1] == 168) ||
               (b[0] == 172 && b[1] >= 16 && b[1] <= 31) || (b[0] == 169 && b[1] == 254);
    }
    if (a->sa_family == AF_INET6) {
        const struct in6_addr *x = &((const struct sockaddr_in6 *)a)->sin6_addr;
        return IN6_IS_ADDR_LOOPBACK(x) || IN6_IS_ADDR_LINKLOCAL(x) || (x->s6_addr[0] & 0xfe) == 0xfc;
    }
    return 0;
}

static int is_ip_literal(const char *s) {
    struct in_addr a; struct in6_addr b;
    return inet_pton(AF_INET, s, &a) == 1 || inet_pton(AF_INET6, s, &b) == 1;
}

// 0 = bỏ qua, 1 = TCP, 2 = UDP
static int classify(int fd, const struct sockaddr *a) {
    if (!a || (a->sa_family != AF_INET && a->sa_family != AF_INET6)) return 0;
    if (is_local_sa(a)) return 0;
    int t = 0; socklen_t tl = sizeof t;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &t, &tl) != 0) return 0;
    return t == SOCK_STREAM ? 1 : (t == SOCK_DGRAM ? 2 : 0);
}

#pragma mark - DNS giả (không rò DNS)

static uint32_t fake_index_for(const char *name) {
    NSString *k = [[NSString stringWithUTF8String:name] lowercaseString];
    pthread_mutex_lock(&gMapLock);
    NSNumber *n = gHostIdx[k];
    if (!n) {
        if (gIdxHost.count >= 60000) { [gHostIdx removeAllObjects]; [gIdxHost removeAllObjects]; [gIdxHost addObject:@""]; }
        [gIdxHost addObject:k];
        n = @(gIdxHost.count - 1);
        gHostIdx[k] = n;
    }
    pthread_mutex_unlock(&gMapLock);
    return n.unsignedIntValue;
}

static NSString *host_for_fake(uint32_t idx) {
    NSString *h = nil;
    pthread_mutex_lock(&gMapLock);
    if (idx > 0 && idx < gIdxHost.count) h = gIdxHost[idx];
    pthread_mutex_unlock(&gMapLock);
    return h;
}

static int is_fake_v4(const struct sockaddr *a, uint32_t *idx) {
    if (a->sa_family != AF_INET) return 0;
    const uint8_t *b = (const uint8_t *)&((const struct sockaddr_in *)a)->sin_addr;
    if (b[0] != 198 || b[1] != 18) return 0;
    *idx = ((uint32_t)b[2] << 8) | b[3];
    return 1;
}

// Khi proxy tắt mà app còn giữ IP giả -> phân giải lại hostname thật
static int unfake(const struct sockaddr *a, struct sockaddr_storage *o, socklen_t *ol) {
    uint32_t idx;
    if (!is_fake_v4(a, &idx)) return 0;
    NSString *h = host_for_fake(idx);
    if (!h.length) return 0;
    char ps[8]; snprintf(ps, sizeof ps, "%d", ntohs(((const struct sockaddr_in *)a)->sin_port));
    struct addrinfo hint; memset(&hint, 0, sizeof hint);
    hint.ai_family = AF_INET; hint.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (orig_getaddrinfo(h.UTF8String, ps, &hint, &res) != 0 || !res) return 0;
    memcpy(o, res->ai_addr, res->ai_addrlen); *ol = res->ai_addrlen;
    freeaddrinfo(res);
    return 1;
}

// đích -> chuỗi host (hostname gốc nếu là IP giả) + port
static void describe_dest(const struct sockaddr *a, char *host, size_t hl, int *port) {
    uint32_t idx;
    if (a->sa_family == AF_INET) {
        const struct sockaddr_in *s = (const struct sockaddr_in *)a;
        *port = ntohs(s->sin_port);
        if (is_fake_v4(a, &idx)) {
            NSString *h = host_for_fake(idx);
            if (h.length) { strlcpy(host, h.UTF8String, hl); return; }
        }
        inet_ntop(AF_INET, &s->sin_addr, host, (socklen_t)hl);
    } else {
        const struct sockaddr_in6 *s = (const struct sockaddr_in6 *)a;
        *port = ntohs(s->sin6_port);
        inet_ntop(AF_INET6, &s->sin6_addr, host, (socklen_t)hl);
    }
}

#pragma mark - Handshake proxy

static int resolve_proxy(int fam, struct sockaddr_storage *out, socklen_t *ol, const PXCfg *c) {
    char ps[8]; snprintf(ps, sizeof ps, "%d", c->port);
    struct addrinfo h; memset(&h, 0, sizeof h);
    h.ai_family = AF_UNSPEC; h.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (orig_getaddrinfo(c->host, ps, &h, &res) != 0 || !res) return -1;
    int ok = -1;
    for (struct addrinfo *p = res; p && ok != 0; p = p->ai_next) {
        if (p->ai_family == fam) { memcpy(out, p->ai_addr, p->ai_addrlen); *ol = p->ai_addrlen; ok = 0; }
    }
    if (ok != 0 && fam == AF_INET6) {   // socket v6 + proxy v4 -> v4-mapped
        for (struct addrinfo *p = res; p && ok != 0; p = p->ai_next) {
            if (p->ai_family == AF_INET) {
                struct sockaddr_in6 m; memset(&m, 0, sizeof m);
                m.sin6_len = sizeof m; m.sin6_family = AF_INET6;
                m.sin6_port = ((struct sockaddr_in *)p->ai_addr)->sin_port;
                m.sin6_addr.s6_addr[10] = 0xff; m.sin6_addr.s6_addr[11] = 0xff;
                memcpy(&m.sin6_addr.s6_addr[12], &((struct sockaddr_in *)p->ai_addr)->sin_addr, 4);
                memcpy(out, &m, sizeof m); *ol = sizeof m; ok = 0;
            }
        }
    }
    freeaddrinfo(res);
    return ok;
}

// Trả: 0 = OK, -1 = lỗi proxy (mạng/giao thức/xác thực), -2 = proxy trả lời nhưng từ chối đích
static int socks5_hs(int fd, const PXCfg *c, const char *dh, int dp) {
    unsigned char b[600], r[8];
    int auth = c->user[0] != 0;
    if (auth) { b[0] = 5; b[1] = 2; b[2] = 0; b[3] = 2; if (wr(fd, b, 4)) return -1; }
    else      { b[0] = 5; b[1] = 1; b[2] = 0;           if (wr(fd, b, 3)) return -1; }
    if (rd(fd, r, 2) || r[0] != 5) return -1;
    if (r[1] == 2) {
        size_t ul = strlen(c->user), pl = strlen(c->pass);
        if (ul > 255 || pl > 255) return -1;
        size_t n = 0;
        b[n++] = 1; b[n++] = (unsigned char)ul; memcpy(b + n, c->user, ul); n += ul;
        b[n++] = (unsigned char)pl; memcpy(b + n, c->pass, pl); n += pl;
        if (wr(fd, b, n) || rd(fd, r, 2) || r[1] != 0) return -1;
    } else if (r[1] != 0) return -1;

    size_t n = 0;
    struct in_addr a4; struct in6_addr a6;
    b[n++] = 5; b[n++] = 1; b[n++] = 0;
    if (inet_pton(AF_INET, dh, &a4) == 1)       { b[n++] = 1; memcpy(b + n, &a4, 4);  n += 4; }
    else if (inet_pton(AF_INET6, dh, &a6) == 1) { b[n++] = 4; memcpy(b + n, &a6, 16); n += 16; }
    else {
        size_t l = strlen(dh);
        if (l > 255) return -2;
        b[n++] = 3; b[n++] = (unsigned char)l; memcpy(b + n, dh, l); n += l;
    }
    b[n++] = (unsigned char)(dp >> 8); b[n++] = (unsigned char)(dp & 255);
    if (wr(fd, b, n)) return -1;
    unsigned char h[4];
    if (rd(fd, h, 4) || h[0] != 5) return -1;
    if (h[1] != 0) return -2;
    unsigned char skip[300]; unsigned char l = 0;
    if (h[3] == 1) { if (rd(fd, skip, 6)) return -1; }
    else if (h[3] == 4) { if (rd(fd, skip, 18)) return -1; }
    else if (h[3] == 3) { if (rd(fd, &l, 1) || rd(fd, skip, (size_t)l + 2)) return -1; }
    else return -1;
    return 0;
}

static int http_hs(int fd, const PXCfg *c, const char *dh, int dp) {
    @autoreleasepool {
        char hb[300];
        if (strchr(dh, ':')) snprintf(hb, sizeof hb, "[%s]", dh); else snprintf(hb, sizeof hb, "%s", dh);
        char auth[700] = "";
        if (c->user[0]) {
            NSString *cred = [NSString stringWithFormat:@"%s:%s", c->user, c->pass];
            NSString *b64 = [[cred dataUsingEncoding:NSUTF8StringEncoding] base64EncodedStringWithOptions:0];
            snprintf(auth, sizeof auth, "Proxy-Authorization: Basic %s\r\n", b64.UTF8String);
        }
        char req[1600];
        int n = snprintf(req, sizeof req,
                         "CONNECT %s:%d HTTP/1.1\r\nHost: %s:%d\r\n%sProxy-Connection: Keep-Alive\r\n\r\n",
                         hb, dp, hb, dp, auth);
        if (n <= 0 || wr(fd, req, (size_t)n)) return -1;
        char resp[2048]; int len = 0;
        while (len < (int)sizeof(resp) - 1) {
            if (rd(fd, resp + len, 1)) return -1;
            len++;
            if (len >= 4 && memcmp(resp + len - 4, "\r\n\r\n", 4) == 0) break;
        }
        resp[len] = 0;
        if (len < 12 || strncmp(resp, "HTTP/1.", 7) != 0) return -1;
        int code = atoi(resp + 9);
        return code == 200 ? 0 : (code == 407 ? -1 : -2);
    }
}

// Biến fd (socket TCP mới/đang chờ connect) thành tunnel tới dh:dp qua proxy. Giữ nguyên cờ blocking của app.
static int proxy_tunnel(int fd, int fam, const PXCfg *c, const char *dh, int dp) {
    struct sockaddr_storage ps; socklen_t pl = 0;
    if (!c->host[0] || resolve_proxy(fam, &ps, &pl, c) != 0) return -1;
    int fl = fcntl(fd, F_GETFL, 0);
    struct timeval osr, oss, tmo = { 8, 0 };
    memset(&osr, 0, sizeof osr); memset(&oss, 0, sizeof oss);
    socklen_t tl = sizeof osr;
    getsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &osr, &tl);
    tl = sizeof oss;
    getsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &oss, &tl);
    int one = 1; setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    int rc = -1;
    if (connect_timeout(fd, (struct sockaddr *)&ps, pl, 8000) == 0) {
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tmo, sizeof tmo);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tmo, sizeof tmo);
        rc = (c->type == PX_SOCKS5) ? socks5_hs(fd, c, dh, dp) : http_hs(fd, c, dh, dp);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &osr, sizeof osr);
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &oss, sizeof oss);
    }
    fcntl(fd, F_SETFL, fl);
    return rc;
}

#pragma mark - Health check / kill switch

static void note_fail(void) {
    int f = atomic_fetch_add(&g_fail, 1) + 1;
    if (f >= 2 && atomic_load(&g_enabled) && atomic_load(&g_kill) && !atomic_load(&g_blocked)) {
        atomic_store(&g_autoBlocked, true);
        atomic_store(&g_blocked, true);
        kill_tracked();
    }
}

static void health_check(void) {
    if (!atomic_load(&g_enabled)) return;
    PXCfg c; cfg_get(&c);
    if (!c.host[0]) return;
    atomic_store(&g_lastCheck, (long long)time(NULL));
    if (atomic_load(&g_state) != PX_OK) atomic_store(&g_state, PX_CHECKING);
    struct timeval t0, t1; gettimeofday(&t0, NULL);
    int rc = -1, fams[2] = { AF_INET, AF_INET6 };
    for (int i = 0; i < 2 && rc == -1; i++) {
        int s = socket(fams[i], SOCK_STREAM, 0);
        if (s < 0) continue;
        rc = proxy_tunnel(s, fams[i], &c, "1.1.1.1", 443);
        close(s);
    }
    gettimeofday(&t1, NULL);
    if (rc == 0 || rc == -2) {      // proxy trả lời đúng giao thức -> còn sống
        atomic_store(&g_latency, (int)((t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_usec - t0.tv_usec) / 1000));
        atomic_store(&g_fail, 0);
        atomic_store(&g_state, PX_OK);
        if (atomic_load(&g_autoBlocked)) {      // tự khôi phục sau khi kill switch cắt
            atomic_store(&g_autoBlocked, false);
            atomic_store(&g_blocked, false);
        }
    } else {
        atomic_store(&g_state, PX_FAIL);
        note_fail();
    }
}

static void kick_health(void) {
    long long now = (long long)time(NULL);
    if (now - atomic_load(&g_lastCheck) < 2) return;
    dispatch_async(gHQ, ^{ health_check(); });
}

#pragma mark - Hook socket

// TCP của app: handshake proxy ngay trên fd của app
static int tcp_via_proxy(int fd, const struct sockaddr *a) {
    char host[300]; int port = 0;
    describe_dest(a, host, sizeof host, &port);
    PXCfg c; cfg_get(&c);
    int fam = a->sa_family;
    int rc = proxy_tunnel(fd, fam, &c, host, port);
    if (rc == 0) { track(fd); atomic_store(&g_fail, 0); return 0; }
    if (rc == -1) { note_fail(); kick_health(); errno = EHOSTUNREACH; }
    else errno = ECONNREFUSED;
    return -1;
}

static int hook_connect(int fd, const struct sockaddr *a, socklen_t l) {
    int k = classify(fd, a);
    if (!k) return orig_connect(fd, a, l);
    if (atomic_load(&g_blocked)) { errno = ENETDOWN; return -1; }
    if (!atomic_load(&g_enabled)) {
        struct sockaddr_storage ss; socklen_t sl;
        if (unfake(a, &ss, &sl)) return orig_connect(fd, (struct sockaddr *)&ss, sl);
        return orig_connect(fd, a, l);
    }
    if (k == 2) {
        if (atomic_load(&g_blockUDP)) { errno = ENETUNREACH; return -1; }
        return orig_connect(fd, a, l);
    }
    return tcp_via_proxy(fd, a);
}

static int hook_connectx(int fd, const sa_endpoints_t *ep, sae_associd_t aid, unsigned int flags,
                         const struct iovec *iov, unsigned int iovcnt, size_t *len, sae_connid_t *cid) {
    const struct sockaddr *dst = ep ? ep->sae_dstaddr : NULL;
    int k = classify(fd, dst);
    if (!k) return orig_connectx(fd, ep, aid, flags, iov, iovcnt, len, cid);
    if (atomic_load(&g_blocked)) { errno = ENETDOWN; return -1; }
    if (!atomic_load(&g_enabled)) {
        struct sockaddr_storage ss; socklen_t sl;
        if (unfake(dst, &ss, &sl)) {
            sa_endpoints_t e2 = *ep;
            e2.sae_dstaddr = (struct sockaddr *)&ss; e2.sae_dstaddrlen = sl;
            return orig_connectx(fd, &e2, aid, flags, iov, iovcnt, len, cid);
        }
        return orig_connectx(fd, ep, aid, flags, iov, iovcnt, len, cid);
    }
    if (k == 2) {
        if (atomic_load(&g_blockUDP)) { errno = ENETUNREACH; return -1; }
        return orig_connectx(fd, ep, aid, flags, iov, iovcnt, len, cid);
    }
    if (tcp_via_proxy(fd, dst) != 0) return -1;
    if (cid) *cid = SAE_CONNID_ANY;
    size_t sent = 0;
    if (iov && iovcnt > 0) { ssize_t w = writev(fd, iov, (int)iovcnt); if (w > 0) sent = (size_t)w; }
    if (len) *len = sent;
    return 0;
}

static int hook_getaddrinfo(const char *node, const char *service, const struct addrinfo *hints, struct addrinfo **res) {
    if (!node || is_ip_literal(node) || !strcasecmp(node, "localhost") ||
        (strlen(node) > 6 && !strcasecmp(node + strlen(node) - 6, ".local")))
        return orig_getaddrinfo(node, service, hints, res);
    if (atomic_load(&g_blocked)) return EAI_AGAIN;
    if (!atomic_load(&g_enabled)) return orig_getaddrinfo(node, service, hints, res);
    if (hints && (hints->ai_family == AF_INET6 || (hints->ai_flags & AI_NUMERICHOST)))
        return orig_getaddrinfo(node, service, hints, res);
    uint32_t idx = fake_index_for(node);
    char ip[32]; snprintf(ip, sizeof ip, "198.18.%u.%u", (idx >> 8) & 255, idx & 255);
    struct addrinfo h; memset(&h, 0, sizeof h);
    if (hints) h = *hints;
    h.ai_family = AF_INET;
    h.ai_flags = (h.ai_flags | AI_NUMERICHOST) & ~(AI_ADDRCONFIG | AI_CANONNAME);
    h.ai_next = NULL; h.ai_addr = NULL; h.ai_canonname = NULL;
    return orig_getaddrinfo(ip, service, &h, res);
}

static int hook_close(int fd) {
    if (fd >= 0 && fd < PX_MAXFD) atomic_store(&gTracked[fd], 0);
    return orig_close(fd);
}

static void install_hooks(void) {
    orig_connect     = dlsym(RTLD_DEFAULT, "connect");
    orig_connectx    = dlsym(RTLD_DEFAULT, "connectx");
    orig_getaddrinfo = dlsym(RTLD_DEFAULT, "getaddrinfo");
    orig_close       = dlsym(RTLD_DEFAULT, "close");
    struct rebinding rb[] = {
        { "connect",     (void *)hook_connect,     (void **)&orig_connect },
        { "connectx",    (void *)hook_connectx,    (void **)&orig_connectx },
        { "getaddrinfo", (void *)hook_getaddrinfo, (void **)&orig_getaddrinfo },
        { "close",       (void *)hook_close,       (void **)&orig_close },
    };
    rebind_symbols(rb, 4);
}

#pragma mark - SOCKS5 server cục bộ (cho NSURLSession)

static int direct_open(const char *host, int port) {
    char ps[8]; snprintf(ps, sizeof ps, "%d", port);
    struct addrinfo h; memset(&h, 0, sizeof h);
    h.ai_family = AF_UNSPEC; h.ai_socktype = SOCK_STREAM;
    struct addrinfo *res = NULL;
    if (orig_getaddrinfo(host, ps, &h, &res) != 0 || !res) return -1;
    int out = -1;
    for (struct addrinfo *p = res; p && out < 0; p = p->ai_next) {
        int s = socket(p->ai_family, SOCK_STREAM, 0);
        if (s < 0) continue;
        int one = 1; setsockopt(s, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
        if (connect_timeout(s, p->ai_addr, p->ai_addrlen, 8000) == 0) out = s; else close(s);
    }
    freeaddrinfo(res);
    return out;
}

static int open_upstream(const PXCfg *c, const char *h, int port, int *err) {
    int last = -1, fams[2] = { AF_INET, AF_INET6 };
    for (int i = 0; i < 2; i++) {
        int s = socket(fams[i], SOCK_STREAM, 0);
        if (s < 0) continue;
        int rc = proxy_tunnel(s, fams[i], c, h, port);
        if (rc == 0) return s;
        close(s);
        last = rc;
        if (rc == -2) break;
    }
    *err = last;
    return -1;
}

static void relay(int a, int b) {
    char *buf = malloc(65536);
    struct pollfd p[2] = { { a, POLLIN, 0 }, { b, POLLIN, 0 } };
    int one = 1;
    setsockopt(a, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    setsockopt(b, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    for (;;) {
        int pr = poll(p, 2, 60000);
        if (pr < 0) { if (errno == EINTR) continue; break; }
        if (pr == 0) continue;
        int done = 0;
        for (int i = 0; i < 2 && !done; i++) {
            if (p[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                ssize_t n = recv(p[i].fd, buf, 65536, 0);
                if (n <= 0 || wr(p[1 - i].fd, buf, (size_t)n)) done = 1;
            }
        }
        if (done) break;
    }
    shutdown(a, SHUT_RDWR); shutdown(b, SHUT_RDWR);
    close(a); close(b);
    free(buf);
}

static void local_reply(int c, unsigned char code) {
    unsigned char r[10] = { 5, code, 0, 1, 0, 0, 0, 0, 0, 0 };
    wr(c, r, 10);
}

// 0 = đã chuyển quyền sở hữu fd cho relay, khác 0 = caller đóng c
static int local_session(int c) {
    int one = 1; setsockopt(c, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof one);
    struct timeval tv = { 10, 0 };
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    unsigned char b[300], hdr[4], pp[2], l = 0;
    char host[300];
    if (rd(c, b, 2) || b[0] != 5) return 1;
    if (rd(c, b, b[1])) return 1;
    if (wr(c, "\x05\x00", 2)) return 1;
    if (rd(c, hdr, 4) || hdr[0] != 5) return 1;
    if (hdr[1] != 1) { local_reply(c, 7); return 1; }
    if (hdr[3] == 1)      { if (rd(c, b, 4))  return 1; inet_ntop(AF_INET,  b, host, sizeof host); }
    else if (hdr[3] == 4) { if (rd(c, b, 16)) return 1; inet_ntop(AF_INET6, b, host, sizeof host); }
    else if (hdr[3] == 3) { if (rd(c, &l, 1) || rd(c, host, l)) return 1; host[l] = 0; }
    else return 1;
    if (rd(c, pp, 2)) return 1;
    int port = (pp[0] << 8) | pp[1];
    memset(&tv, 0, sizeof tv);
    setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);

    if (atomic_load(&g_blocked)) { local_reply(c, 2); return 1; }
    int u = -1;
    if (atomic_load(&g_enabled)) {
        PXCfg cfg; cfg_get(&cfg);
        int err = 0;
        u = open_upstream(&cfg, host, port, &err);
        if (u < 0) {
            if (err == -1) { note_fail(); kick_health(); }
            local_reply(c, err == -2 ? 5 : 1);
            return 1;
        }
        track(u);
    } else {
        u = direct_open(host, port);
        if (u < 0) { local_reply(c, 4); return 1; }
    }
    local_reply(c, 0);
    relay(c, u);
    return 0;
}

static void *local_conn(void *arg) {
    int c = (int)(intptr_t)arg;
    if (local_session(c) != 0) close(c);
    return NULL;
}

static void *accept_loop(void *arg) {
    int s = (int)(intptr_t)arg;
    for (;;) {
        int c = accept(s, NULL, NULL);
        if (c < 0) { if (errno != EINTR && errno != ECONNABORTED) usleep(100000); continue; }
        spawn(local_conn, (void *)(intptr_t)c);
    }
    return NULL;
}

static void local_server_start(void) {
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return;
    int one = 1; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_len = sizeof a; a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); a.sin_port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 64) != 0) { close(s); return; }
    socklen_t l = sizeof a;
    getsockname(s, (struct sockaddr *)&a, &l);
    gLocalPort = ntohs(a.sin_port);
    spawn(accept_loop, (void *)(intptr_t)s);
}

#pragma mark - Swizzle NSURLSessionConfiguration

static IMP gOrigProxyDict;
static NSDictionary *px_connectionProxyDictionary(id self, SEL _cmd) {
    if (gLocalPort && (atomic_load(&g_enabled) || atomic_load(&g_blocked))) {
        return @{ @"SOCKSEnable": @1, @"SOCKSProxy": @"127.0.0.1", @"SOCKSPort": @(gLocalPort) };
    }
    return ((NSDictionary *(*)(id, SEL))gOrigProxyDict)(self, _cmd);
}

static void swizzle_urlsession(void) {
    Class cls = [[NSURLSessionConfiguration defaultSessionConfiguration] class];
    Method m = class_getInstanceMethod(cls, @selector(connectionProxyDictionary));
    if (!m) return;
    gOrigProxyDict = method_getImplementation(m);
    method_setImplementation(m, (IMP)px_connectionProxyDictionary);
}

#pragma mark - Cấu hình (lưu / nạp / parse)

static NSString *const kPXKey = @"PXProxyMenuConfig";

static void PXSave(void) {
    PXCfg c; cfg_get(&c);
    NSDictionary *d = @{
        @"type": @(c.type), @"host": @(c.host), @"port": @(c.port), @"user": @(c.user), @"pass": @(c.pass),
        @"enabled": @(atomic_load(&g_enabled)), @"kill": @(atomic_load(&g_kill)), @"udp": @(atomic_load(&g_blockUDP)),
    };
    [[NSUserDefaults standardUserDefaults] setObject:d forKey:kPXKey];
}

static void PXLoad(void) {
    atomic_store(&g_kill, true);
    atomic_store(&g_blockUDP, true);
    NSDictionary *d = [[NSUserDefaults standardUserDefaults] dictionaryForKey:kPXKey];
    if (!d) return;
    pthread_mutex_lock(&gLock);
    gCfg.type = [d[@"type"] intValue];
    strlcpy(gCfg.host, [d[@"host"] UTF8String] ?: "", sizeof gCfg.host);
    gCfg.port = [d[@"port"] intValue];
    strlcpy(gCfg.user, [d[@"user"] UTF8String] ?: "", sizeof gCfg.user);
    strlcpy(gCfg.pass, [d[@"pass"] UTF8String] ?: "", sizeof gCfg.pass);
    pthread_mutex_unlock(&gLock);
    atomic_store(&g_kill, [d[@"kill"] ?: @YES boolValue]);
    atomic_store(&g_blockUDP, [d[@"udp"] ?: @YES boolValue]);
    if ([d[@"enabled"] boolValue] && gCfg.host[0]) {
        atomic_store(&g_enabled, true);
        atomic_store(&g_state, PX_CHECKING);
    }
}

// Hỗ trợ: scheme://user:pass@host:port | user:pass@host:port | host:port | host:port:user:pass
static BOOL PXParse(NSString *s, int defType, int *type, NSString **host, int *port, NSString **user, NSString **pass) {
    s = [s stringByTrimmingCharactersInSet:NSCharacterSet.whitespaceAndNewlineCharacterSet];
    int t = defType;
    NSRange r = [s rangeOfString:@"://"];
    if (r.location != NSNotFound) {
        NSString *sch = [[s substringToIndex:r.location] lowercaseString];
        if ([sch hasPrefix:@"socks"]) t = PX_SOCKS5;
        else if ([sch hasPrefix:@"http"]) t = PX_HTTP;
        else return NO;
        s = [s substringFromIndex:r.location + 3];
    }
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet characterSetWithCharactersInString:@"/ "]];
    NSString *u = @"", *p = @"", *hp = s;
    NSRange at = [s rangeOfString:@"@" options:NSBackwardsSearch];
    if (at.location != NSNotFound) {
        NSString *cred = [s substringToIndex:at.location];
        hp = [s substringFromIndex:at.location + 1];
        NSRange c = [cred rangeOfString:@":"];
        if (c.location != NSNotFound) { u = [cred substringToIndex:c.location]; p = [cred substringFromIndex:c.location + 1]; }
        else u = cred;
    }
    NSArray<NSString *> *parts = [hp componentsSeparatedByString:@":"];
    NSString *h; int pt;
    if (parts.count == 2) { h = parts[0]; pt = parts[1].intValue; }
    else if (parts.count == 4 && at.location == NSNotFound) { h = parts[0]; pt = parts[1].intValue; u = parts[2]; p = parts[3]; }
    else return NO;
    if (h.length == 0 || pt <= 0 || pt > 65535) return NO;
    *type = t; *host = h; *port = pt; *user = u; *pass = p;
    return YES;
}

static NSString *PXApplyString(NSString *s, int defType) {
    int t, port; NSString *h, *u, *p;
    if (!PXParse(s, defType, &t, &h, &port, &u, &p))
        return @"Định dạng proxy không hợp lệ.\nVí dụ:\nsocks5://user:pass@1.2.3.4:1080\nhttp://1.2.3.4:8080\n1.2.3.4:8080:user:pass";
    pthread_mutex_lock(&gLock);
    gCfg.type = t; gCfg.port = port;
    strlcpy(gCfg.host, h.UTF8String, sizeof gCfg.host);
    strlcpy(gCfg.user, u.UTF8String, sizeof gCfg.user);
    strlcpy(gCfg.pass, p.UTF8String, sizeof gCfg.pass);
    pthread_mutex_unlock(&gLock);
    kill_tracked();                         // ép kết nối cũ đi lại bằng proxy mới
    atomic_store(&g_fail, 0);
    atomic_store(&g_state, PX_CHECKING);
    atomic_store(&g_enabled, true);
    if (atomic_load(&g_autoBlocked)) { atomic_store(&g_autoBlocked, false); atomic_store(&g_blocked, false); }
    PXSave();
    dispatch_async(gHQ, ^{ health_check(); });
    return nil;
}

static void PXDisable(void) {
    atomic_store(&g_enabled, false);
    atomic_store(&g_state, PX_OFF);
    atomic_store(&g_fail, 0);
    if (atomic_load(&g_autoBlocked)) { atomic_store(&g_autoBlocked, false); atomic_store(&g_blocked, false); }
    PXSave();
}

static NSString *PXStatusText(void) {
    PXCfg c; cfg_get(&c);
    bool en = atomic_load(&g_enabled), bl = atomic_load(&g_blocked);
    int st = atomic_load(&g_state);
    NSString *addr = c.host[0] ? [NSString stringWithFormat:@"%s://%s:%d", c.type == PX_SOCKS5 ? "socks5" : "http", c.host, c.port]
                               : @"(chưa cài proxy)";
    NSString *l1;
    if (!en) l1 = @"⚪ Proxy: TẮT (kết nối trực tiếp)";
    else if (st == PX_OK) l1 = [NSString stringWithFormat:@"🟢 Proxy: HOẠT ĐỘNG · %d ms", atomic_load(&g_latency)];
    else if (st == PX_FAIL) l1 = @"🔴 Proxy: LỖI / không kết nối được";
    else l1 = @"🟡 Proxy: đang kiểm tra…";
    NSString *l3 = bl ? (atomic_load(&g_autoBlocked) ? @"⛔ Mạng: ĐÃ CẮT (kill switch tự động)" : @"⛔ Mạng: ĐÃ CẮT (thủ công)")
                      : @"✅ Mạng: bình thường";
    return [NSString stringWithFormat:@"%@\n%@\n%@", l1, addr, l3];
}

#pragma mark - UI

@interface PXWindow : UIWindow @end
@implementation PXWindow
- (UIView *)hitTest:(CGPoint)p withEvent:(UIEvent *)e {
    UIView *v = [super hitTest:p withEvent:e];
    return (v == self || v == self.rootViewController.view) ? nil : v;   // chạm xuyên xuống app
}
@end

@interface PXVC : UIViewController <UITextFieldDelegate>
@property (nonatomic, strong) UIButton *fab, *btnCut;
@property (nonatomic, strong) UIView *panel;
@property (nonatomic, strong) UILabel *status;
@property (nonatomic, strong) UISegmentedControl *seg;
@property (nonatomic, strong) UITextField *field;
@property (nonatomic, strong) UISwitch *swKill, *swUDP;
@end

static UIButton *PXBtn(NSString *t, UIColor *c, id target, SEL a) {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:t forState:UIControlStateNormal];
    [b setTitleColor:UIColor.whiteColor forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:13];
    b.titleLabel.adjustsFontSizeToFitWidth = YES;
    b.backgroundColor = c; b.layer.cornerRadius = 8;
    [b.heightAnchor constraintEqualToConstant:36].active = YES;
    [b addTarget:target action:a forControlEvents:UIControlEventTouchUpInside];
    return b;
}

static UIStackView *PXRow(NSArray<UIView *> *v) {
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:v];
    s.axis = UILayoutConstraintAxisHorizontal; s.spacing = 8; s.distribution = UIStackViewDistributionFillEqually;
    return s;
}

static UIStackView *PXSwitchRow(NSString *t, UISwitch *sw) {
    UILabel *l = [UILabel new]; l.text = t; l.textColor = UIColor.whiteColor; l.font = [UIFont systemFontOfSize:13];
    l.numberOfLines = 2;
    UIStackView *s = [[UIStackView alloc] initWithArrangedSubviews:@[l, sw]];
    s.axis = UILayoutConstraintAxisHorizontal; s.spacing = 8; s.alignment = UIStackViewAlignmentCenter;
    return s;
}

@implementation PXVC

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = UIColor.clearColor;

    _fab = [UIButton buttonWithType:UIButtonTypeCustom];
    _fab.frame = CGRectMake(16, 120, 46, 46);
    _fab.layer.cornerRadius = 23; _fab.layer.borderWidth = 2; _fab.layer.borderColor = UIColor.whiteColor.CGColor;
    _fab.titleLabel.font = [UIFont systemFontOfSize:20];
    [_fab setTitle:@"🌐" forState:UIControlStateNormal];
    [_fab addTarget:self action:@selector(togglePanel) forControlEvents:UIControlEventTouchUpInside];
    [_fab addGestureRecognizer:[[UIPanGestureRecognizer alloc] initWithTarget:self action:@selector(drag:)]];
    [self.view addSubview:_fab];

    _panel = [UIView new];
    _panel.translatesAutoresizingMaskIntoConstraints = NO;
    _panel.backgroundColor = [UIColor colorWithWhite:0.1 alpha:0.96];
    _panel.layer.cornerRadius = 16; _panel.hidden = YES;
    [self.view addSubview:_panel];

    UILabel *title = [UILabel new];
    title.text = @"Proxy Menu"; title.textColor = UIColor.whiteColor; title.font = [UIFont boldSystemFontOfSize:17];

    _status = [UILabel new];
    _status.numberOfLines = 0; _status.textColor = UIColor.whiteColor; _status.font = [UIFont systemFontOfSize:13];

    _seg = [[UISegmentedControl alloc] initWithItems:@[@"HTTP", @"SOCKS5"]];
    _seg.selectedSegmentIndex = 1;

    _field = [UITextField new];
    _field.placeholder = @"socks5://user:pass@host:port";
    _field.borderStyle = UITextBorderStyleRoundedRect;
    _field.autocapitalizationType = UITextAutocapitalizationTypeNone;
    _field.autocorrectionType = UITextAutocorrectionTypeNo;
    _field.returnKeyType = UIReturnKeyDone; _field.delegate = self;
    _field.font = [UIFont systemFontOfSize:13];

    _swKill = [UISwitch new]; _swKill.on = atomic_load(&g_kill);
    [_swKill addTarget:self action:@selector(onSwitch) forControlEvents:UIControlEventValueChanged];
    _swUDP = [UISwitch new]; _swUDP.on = atomic_load(&g_blockUDP);
    [_swUDP addTarget:self action:@selector(onSwitch) forControlEvents:UIControlEventValueChanged];

    UIButton *apply = PXBtn(@"Lưu & Bật / Đổi proxy", [UIColor systemBlueColor], self, @selector(onApply));
    UIButton *off   = PXBtn(@"Tắt proxy", [UIColor systemGrayColor], self, @selector(onOff));
    UIButton *chk   = PXBtn(@"Kiểm tra", [UIColor systemGreenColor], self, @selector(onCheck));
    _btnCut = PXBtn(@"Cắt mạng", [UIColor systemRedColor], self, @selector(onCut));
    UIButton *close = PXBtn(@"Đóng menu", [UIColor colorWithWhite:0.3 alpha:1], self, @selector(togglePanel));

    UIStackView *st = [[UIStackView alloc] initWithArrangedSubviews:@[
        title, _status, _seg, _field, PXRow(@[apply, off]), PXRow(@[chk, _btnCut]),
        PXSwitchRow(@"Kill switch: proxy lỗi → tự cắt mạng", _swKill),
        PXSwitchRow(@"Chặn UDP khi bật proxy (chống lộ IP)", _swUDP), close ]];
    st.axis = UILayoutConstraintAxisVertical; st.spacing = 9;
    st.translatesAutoresizingMaskIntoConstraints = NO;
    [_panel addSubview:st];

    [NSLayoutConstraint activateConstraints:@[
        [_panel.centerXAnchor constraintEqualToAnchor:self.view.centerXAnchor],
        [_panel.topAnchor constraintEqualToAnchor:self.view.safeAreaLayoutGuide.topAnchor constant:50],
        [_panel.widthAnchor constraintEqualToConstant:320],
        [st.topAnchor constraintEqualToAnchor:_panel.topAnchor constant:14],
        [st.bottomAnchor constraintEqualToAnchor:_panel.bottomAnchor constant:-14],
        [st.leadingAnchor constraintEqualToAnchor:_panel.leadingAnchor constant:14],
        [st.trailingAnchor constraintEqualToAnchor:_panel.trailingAnchor constant:-14],
    ]];

    [NSTimer scheduledTimerWithTimeInterval:1 target:self selector:@selector(refresh) userInfo:nil repeats:YES];
    [self refresh];
}

- (void)drag:(UIPanGestureRecognizer *)g {
    CGPoint t = [g translationInView:self.view];
    g.view.center = CGPointMake(g.view.center.x + t.x, g.view.center.y + t.y);
    [g setTranslation:CGPointZero inView:self.view];
}

- (void)togglePanel {
    _panel.hidden = !_panel.hidden;
    if (!_panel.hidden) {
        PXCfg c; cfg_get(&c);
        _seg.selectedSegmentIndex = c.type;
        if (c.host[0]) {
            NSString *cred = c.user[0] ? [NSString stringWithFormat:@"%s:%s@", c.user, c.pass] : @"";
            _field.text = [NSString stringWithFormat:@"%s://%@%s:%d", c.type == PX_SOCKS5 ? "socks5" : "http", cred, c.host, c.port];
        }
        [self refresh];
    } else [_field resignFirstResponder];
}

- (BOOL)textFieldShouldReturn:(UITextField *)tf { [tf resignFirstResponder]; return YES; }

- (void)refresh {
    bool en = atomic_load(&g_enabled), bl = atomic_load(&g_blocked);
    int st = atomic_load(&g_state);
    UIColor *col = !en ? UIColor.systemGrayColor : (st == PX_OK ? UIColor.systemGreenColor
                    : (st == PX_FAIL ? UIColor.systemRedColor : UIColor.systemOrangeColor));
    if (bl) col = UIColor.systemRedColor;
    _fab.backgroundColor = col;
    if (!_panel.hidden) {
        _status.text = PXStatusText();
        [_btnCut setTitle:bl ? @"Khôi phục mạng" : @"Cắt mạng" forState:UIControlStateNormal];
    }
}

- (void)alert:(NSString *)m {
    UIAlertController *a = [UIAlertController alertControllerWithTitle:@"Proxy" message:m preferredStyle:UIAlertControllerStyleAlert];
    [a addAction:[UIAlertAction actionWithTitle:@"OK" style:UIAlertActionStyleDefault handler:nil]];
    [self presentViewController:a animated:YES completion:nil];
}

- (void)onApply {
    [_field resignFirstResponder];
    NSString *err = PXApplyString(_field.text ?: @"", (int)_seg.selectedSegmentIndex);
    if (err) { [self alert:err]; return; }
    PXCfg c; cfg_get(&c);
    _seg.selectedSegmentIndex = c.type;
    [self refresh];
}

- (void)onOff { PXDisable(); [self refresh]; }

- (void)onCheck {
    if (!atomic_load(&g_enabled)) { [self alert:@"Proxy đang tắt. Hãy bấm \"Lưu & Bật\" trước."]; return; }
    atomic_store(&g_lastCheck, 0);
    dispatch_async(gHQ, ^{ health_check(); });
}

- (void)onCut {
    if (atomic_load(&g_blocked)) {
        atomic_store(&g_blocked, false); atomic_store(&g_autoBlocked, false);
    } else {
        atomic_store(&g_autoBlocked, false); atomic_store(&g_blocked, true);
        kill_tracked();
    }
    [self refresh];
}

- (void)onSwitch {
    atomic_store(&g_kill, _swKill.on);
    atomic_store(&g_blockUDP, _swUDP.on);
    if (!_swKill.on && atomic_load(&g_autoBlocked)) {   // tắt kill switch -> thả chặn tự động
        atomic_store(&g_autoBlocked, false); atomic_store(&g_blocked, false);
    }
    PXSave();
}

@end

static PXWindow *gWin;

static void PXShowUI(void) {
    if (gWin) return;
    UIWindowScene *sc = nil;
    for (UIScene *s in UIApplication.sharedApplication.connectedScenes) {
        if ([s isKindOfClass:UIWindowScene.class] && s.activationState == UISceneActivationStateForegroundActive) {
            sc = (UIWindowScene *)s; break;
        }
    }
    gWin = sc ? [[PXWindow alloc] initWithWindowScene:sc] : [[PXWindow alloc] initWithFrame:UIScreen.mainScreen.bounds];
    gWin.windowLevel = UIWindowLevelAlert + 1000;
    gWin.backgroundColor = UIColor.clearColor;
    gWin.rootViewController = [PXVC new];
    gWin.hidden = NO;
}

#pragma mark - Khởi tạo

__attribute__((constructor))
static void px_init(void) {
    @autoreleasepool {
        gHostIdx = [NSMutableDictionary new];
        gIdxHost = [NSMutableArray arrayWithObject:@""];
        gHQ = dispatch_queue_create("px.health", DISPATCH_QUEUE_SERIAL);
        install_hooks();
        PXLoad();
        local_server_start();
        swizzle_urlsession();

        dispatch_source_t t = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, gHQ);
        dispatch_source_set_timer(t, dispatch_time(DISPATCH_TIME_NOW, 2 * NSEC_PER_SEC), 5 * NSEC_PER_SEC, NSEC_PER_SEC);
        dispatch_source_set_event_handler(t, ^{ health_check(); });
        dispatch_resume(t);
        objc_setAssociatedObject([NSObject class], "px_timer", t, OBJC_ASSOCIATION_RETAIN_NONATOMIC);

        [[NSNotificationCenter defaultCenter] addObserverForName:UIApplicationDidBecomeActiveNotification
                                                          object:nil queue:NSOperationQueue.mainQueue
                                                      usingBlock:^(NSNotification *n) { PXShowUI(); }];
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, 3 * NSEC_PER_SEC), dispatch_get_main_queue(), ^{ PXShowUI(); });
    }
}
