/* admin_http.cpp - GET /stats and token-authenticated POST /upload on :8080. */
#include "admin_http.h"

#include <lwip/inet.h>
#include <lwip/sockets.h>

#include <Arduino.h>
#include <esp_heap_caps.h>

#include "blocklist_lookup.h"
#include "blocklist_store.h"
#include "dns_server.h"
#include "flash_upload.h"
#include "secrets.h"

#include <fcntl.h>
#include <string.h>

#define HTTP_PORT 8080
#define HTTP_MAX_BODY (720 * 1024) /* generous; real list ~701 KB */
#define HTTP_REQ_MAX 1024
#define HTTP_IDLE_MS 8000

typedef enum { HS_IDLE = 0, HS_REQ, HS_BODY, HS_REPLY } http_state;

static int s_listen = -1;
static int s_fd = -1;
static http_state s_state = HS_IDLE;
static char s_req[HTTP_REQ_MAX];
static size_t s_req_len = 0;
static uint8_t *s_body = NULL; /* allocated lazily for uploads */
static size_t s_body_len = 0, s_body_cap = 0, s_content_len = 0;
static char s_out[512];
static size_t s_out_len = 0, s_out_off = 0;
static uint32_t s_start = 0;
static bool s_do_upload = false;
static bool s_auth_ok = false;

static void set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl >= 0)
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void conn_reset(void) {
  if (s_fd >= 0)
    close(s_fd);
  s_fd = -1;
  s_state = HS_IDLE;
  s_req_len = 0;
  s_body_len = 0;
  s_content_len = 0;
  s_out_len = s_out_off = 0;
  s_do_upload = false;
  s_auth_ok = false;
  if (s_body) {
    free(s_body);
    s_body = NULL;
    s_body_cap = 0;
  }
}

int admin_http_init(void) {
  s_body = NULL;
  s_body_cap = 0;
  s_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s_listen < 0) {
    Serial.printf("[http] socket failed: %d\n", errno);
    return -1;
  }
  int one = 1;
  setsockopt(s_listen, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(HTTP_PORT);
  a.sin_addr.s_addr = IPADDR_ANY;
  if (bind(s_listen, (struct sockaddr *)&a, sizeof(a)) < 0) {
    Serial.printf("[http] bind :%d failed: %d\n", HTTP_PORT, errno);
    close(s_listen);
    s_listen = -1;
    return -1;
  }
  listen(s_listen, 2);
  set_nonblock(s_listen);
  Serial.printf("[http] admin server on :%d (/stats, /upload)\n", HTTP_PORT);
  return 0;
}

int admin_http_fdset(fd_set *rfds, fd_set *wfds) {
  int maxfd = -1;
  if (s_listen >= 0) {
    FD_SET(s_listen, rfds);
    maxfd = s_listen;
  }
  if (s_state == HS_BODY && s_fd >= 0) {
    FD_SET(s_fd, rfds);
    if (s_fd > maxfd)
      maxfd = s_fd;
  }
  if (s_state == HS_REPLY && s_fd >= 0) {
    FD_SET(s_fd, wfds);
    if (s_fd > maxfd)
      maxfd = s_fd;
  }
  if (s_state == HS_REQ && s_fd >= 0) {
    FD_SET(s_fd, rfds);
    if (s_fd > maxfd)
      maxfd = s_fd;
  }
  return maxfd + 1;
}

static void reply_str(int code, const char *status, const char *content_type,
                      const char *body) {
  int n =
      snprintf(s_out, sizeof(s_out),
               "HTTP/1.0 %d %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\n"
               "Connection: close\r\n\r\n%s",
               code, status, content_type, strlen(body), body);
  s_out_len = (n > 0) ? (size_t)n : 0;
  s_out_off = 0;
  s_state = HS_REPLY;
}

static void build_stats(void) {
  dns_stats st;
  dns_server_stats(&st);
  char json[400];
  snprintf(
      json, sizeof(json),
      "{\"queries\":%u,\"blocked\":%u,\"forwarded\":%u,\"forwarded_ok\":%u,"
      "\"cached\":%u,\"errors\":%u,\"blocklist\":%u,"
      "\"heap_free\":%u,\"psram_free\":%u,\"psram_total\":%u,\"uptime_ms\":%u}"
      "\n",
      (unsigned)st.queries, (unsigned)st.blocked, (unsigned)st.forwarded,
      (unsigned)st.forwarded_ok, (unsigned)st.cached, (unsigned)st.errors,
      (unsigned)blocklist_store_count(), (unsigned)ESP.getFreeHeap(),
      (unsigned)heap_caps_get_free_size(MALLOC_CAP_SPIRAM),
      (unsigned)heap_caps_get_total_size(MALLOC_CAP_SPIRAM),
      (unsigned)millis());
  reply_str(200, "OK", "application/json", json);
}

/* Returns 1 if the request headers contain a matching X-Blocklist-Token. */
static int check_token(const char *req) {
  const char *h = strstr(req, "X-Blocklist-Token:");
  if (!h)
    h = strstr(req, "x-blocklist-token:");
  if (!h)
    return 0;
  h += strlen("X-Blocklist-Token:");
  while (*h == ' ' || *h == '\t')
    h++;
  const char *end = h;
  while (*end && *end != '\r' && *end != '\n')
    end++;
  return fu_token_eq(h, (size_t)(end - h), ESPHOLE_UPLOAD_TOKEN,
                     strlen(ESPHOLE_UPLOAD_TOKEN));
}

static void parse_request_line(void) {
  s_req[s_req_len] = '\0';
  char *hdr_end = strstr(s_req, "\r\n\r\n");
  if (!hdr_end)
    hdr_end = strstr(s_req, "\n\n");

  bool is_upload = (strncmp(s_req, "POST /upload", 12) == 0);
  bool is_stats = (strncmp(s_req, "GET /stats", 10) == 0);

  if (!is_upload && !is_stats) {
    reply_str(404, "Not Found", "text/plain", "not found\n");
    return;
  }

  if (is_stats) {
    build_stats();
    return;
  }

  /* upload: auth + Content-Length */
  s_auth_ok = check_token(s_req);
  if (!s_auth_ok) {
    reply_str(401, "Unauthorized", "text/plain", "bad token\n");
    return;
  }

  const char *cl = strstr(s_req, "Content-Length:");
  if (!cl)
    cl = strstr(s_req, "content-length:");
  long content_len = 0;
  if (cl)
    content_len = atol(cl + 15);
  if (content_len <= 0 || content_len > HTTP_MAX_BODY) {
    reply_str(400, "Bad Request", "text/plain", "bad content-length\n");
    return;
  }
  s_content_len = (size_t)content_len;

  /* allocate body buffer in PSRAM */
  s_body = (uint8_t *)heap_caps_malloc(s_content_len,
                                       MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
  if (!s_body)
    s_body = (uint8_t *)heap_caps_malloc(s_content_len,
                                         MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (!s_body) {
    reply_str(500, "Internal", "text/plain", "oom\n");
    return;
  }
  s_body_cap = s_content_len;
  s_body_len = 0;

  /* bytes already received after the header block */
  size_t hdr_bytes = (size_t)(hdr_end - s_req) +
                     ((hdr_end == strstr(s_req, "\r\n\r\n")) ? 4 : 2);
  size_t already = s_req_len - hdr_bytes;
  if (already > 0) {
    size_t copy = (already < s_content_len) ? already : s_content_len;
    memcpy(s_body, s_req + hdr_bytes, copy);
    s_body_len = copy;
  }
  s_do_upload = true;
  s_state = (s_body_len >= s_content_len) ? HS_REPLY : HS_BODY;
  if (s_state == HS_REPLY) {
    int r = blocklist_store_update(s_body, s_body_len);
    char msg[80];
    snprintf(msg, sizeof(msg),
             r == 0 ? "{\"ok\":true}\n" : "{\"ok\":false,\"err\":%d}\n", r);
    reply_str(r == 0 ? 200 : 500, r == 0 ? "OK" : "Error", "application/json",
              msg);
  }
}

static void do_read(void) {
  if (s_state == HS_REQ) {
    ssize_t n = recv(s_fd, s_req + s_req_len, sizeof(s_req) - 1 - s_req_len, 0);
    if (n <= 0) {
      conn_reset();
      return;
    }
    s_req_len += (size_t)n;
    if (strstr(s_req, "\r\n\r\n") || strstr(s_req, "\n\n"))
      parse_request_line();
  } else if (s_state == HS_BODY) {
    ssize_t n = recv(s_fd, s_body + s_body_len, s_content_len - s_body_len, 0);
    if (n <= 0) {
      conn_reset();
      return;
    }
    s_body_len += (size_t)n;
    if (s_body_len >= s_content_len) {
      int r = blocklist_store_update(s_body, s_body_len);
      char msg[80];
      snprintf(msg, sizeof(msg),
               r == 0 ? "{\"ok\":true}\n" : "{\"ok\":false,\"err\":%d}\n", r);
      reply_str(r == 0 ? 200 : 500, r == 0 ? "OK" : "Error", "application/json",
                msg);
    }
  }
}

static void do_write(void) {
  if (s_state != HS_REPLY || s_out_off >= s_out_len) {
    conn_reset();
    return;
  }
  ssize_t n = send(s_fd, s_out + s_out_off, s_out_len - s_out_off, 0);
  if (n <= 0) {
    conn_reset();
    return;
  }
  s_out_off += (size_t)n;
  if (s_out_off >= s_out_len)
    conn_reset();
}

void admin_http_poll(fd_set *rfds, fd_set *wfds) {
  if (s_listen >= 0 && FD_ISSET(s_listen, rfds)) {
    if (s_state == HS_IDLE) {
      struct sockaddr_in cli;
      socklen_t cl = sizeof(cli);
      int fd = accept(s_listen, (struct sockaddr *)&cli, &cl);
      if (fd >= 0) {
        s_fd = fd;
        set_nonblock(fd);
        s_state = HS_REQ;
        s_req_len = 0;
        s_start = millis();
      }
    } else {
      /* busy: drain one accept to avoid backlog */
      struct sockaddr_in cli;
      socklen_t cl = sizeof(cli);
      int fd = accept(s_listen, (struct sockaddr *)&cli, &cl);
      if (fd >= 0)
        close(fd);
    }
    return;
  }
  if (s_fd < 0)
    return;
  if ((uint32_t)(millis() - s_start) > HTTP_IDLE_MS) {
    conn_reset();
    return;
  }

  if ((s_state == HS_REQ || s_state == HS_BODY) && FD_ISSET(s_fd, rfds))
    do_read();
  if (s_fd >= 0 && s_state == HS_REPLY && FD_ISSET(s_fd, wfds))
    do_write();
}
