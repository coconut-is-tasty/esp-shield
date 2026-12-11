/* tcp_relay.cpp - non-blocking TCP:53 -> upstream TCP relay, bounded
 * connections. */
#include "tcp_relay.h"

#include <lwip/inet.h>
#include <lwip/sockets.h>

#include <Arduino.h>

#include <fcntl.h>
#include <string.h>

#ifndef ESPHOLE_UPSTREAM_IP
#define ESPHOLE_UPSTREAM_IP "1.1.1.1"
#endif
#define TCP_MAX_CONN 4
#define TCP_MAX_MSG 2048 /* max DNS-over-TCP message (2-byte len prefix) */
#define TCP_IDLE_MS 5000

typedef enum { CONN_FREE = 0, CONN_CONNECTING, CONN_RELAY } conn_state;

typedef struct {
  int client_fd; /* fd toward the client */
  int up_fd;     /* fd toward upstream (TCP) */
  conn_state state;
  uint8_t c2u[TCP_MAX_MSG]; /* client -> upstream buffer (len-prefixed) */
  size_t c2u_len, c2u_off;
  uint8_t u2c[TCP_MAX_MSG]; /* upstream -> client buffer (len-prefixed) */
  size_t u2c_len, u2c_off;
  uint32_t start_ms;
} tcp_conn;

static int s_listen = -1;
static tcp_conn s_conns[TCP_MAX_CONN];
static struct sockaddr_in s_upstream;

static void set_nonblock(int fd) {
  int fl = fcntl(fd, F_GETFL, 0);
  if (fl >= 0)
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
}

static void conn_close(tcp_conn *c) {
  if (c->client_fd >= 0) {
    close(c->client_fd);
  }
  if (c->up_fd >= 0) {
    close(c->up_fd);
  }
  c->client_fd = -1;
  c->up_fd = -1;
  c->state = CONN_FREE;
  c->c2u_len = c->c2u_off = 0;
  c->u2c_len = c->u2c_off = 0;
}

int tcp_relay_init(void) {
  for (int i = 0; i < TCP_MAX_CONN; i++) {
    s_conns[i].client_fd = -1;
    s_conns[i].up_fd = -1;
    s_conns[i].state = CONN_FREE;
  }

  s_listen = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  if (s_listen < 0) {
    Serial.printf("[tcp] socket failed: %d\n", errno);
    return -1;
  }
  int one = 1;
  setsockopt(s_listen, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in a;
  memset(&a, 0, sizeof(a));
  a.sin_family = AF_INET;
  a.sin_port = htons(53);
  a.sin_addr.s_addr = IPADDR_ANY;
  if (bind(s_listen, (struct sockaddr *)&a, sizeof(a)) < 0) {
    Serial.printf("[tcp] bind :53 failed: %d\n", errno);
    close(s_listen);
    s_listen = -1;
    return -1;
  }
  if (listen(s_listen, TCP_MAX_CONN) < 0) {
    Serial.printf("[tcp] listen failed: %d\n", errno);
    close(s_listen);
    s_listen = -1;
    return -1;
  }
  set_nonblock(s_listen);

  memset(&s_upstream, 0, sizeof(s_upstream));
  s_upstream.sin_family = AF_INET;
  s_upstream.sin_port = htons(53);
  inet_pton(AF_INET, ESPHOLE_UPSTREAM_IP, &s_upstream.sin_addr);

  Serial.println("[tcp] TCP :53 relay listening");
  return 0;
}

int tcp_relay_fdset(fd_set *rfds, fd_set *wfds) {
  int maxfd = -1;
  if (s_listen >= 0) {
    FD_SET(s_listen, rfds);
    maxfd = s_listen;
  }
  for (int i = 0; i < TCP_MAX_CONN; i++) {
    tcp_conn *c = &s_conns[i];
    if (c->state == CONN_FREE)
      continue;
    if (c->client_fd >= 0) {
      FD_SET(c->client_fd, rfds);
      if (c->client_fd > maxfd)
        maxfd = c->client_fd;
    }
    if (c->up_fd >= 0) {
      if (c->state == CONN_CONNECTING) {
        FD_SET(c->up_fd, wfds);
      } else {
        FD_SET(c->up_fd, rfds);
      }
      FD_SET(c->up_fd, wfds); /* also allow writing buffered data */
      if (c->up_fd > maxfd)
        maxfd = c->up_fd;
    }
  }
  return maxfd + 1;
}

/* Read the 2-byte length-prefixed DNS message fully; returns bytes read or -1.
 */
static int try_read_full(int fd, uint8_t *buf, size_t cap, size_t *got) {
  ssize_t n = recv(fd, buf + *got, cap - *got, 0);
  if (n <= 0)
    return (n == 0) ? 0 : -1;
  *got += (size_t)n;
  return 1;
}

static void accept_client(void) {
  struct sockaddr_in cli;
  socklen_t cl = sizeof(cli);
  int fd = accept(s_listen, (struct sockaddr *)&cli, &cl);
  if (fd < 0)
    return;

  for (int i = 0; i < TCP_MAX_CONN; i++) {
    tcp_conn *c = &s_conns[i];
    if (c->state != CONN_FREE)
      continue;

    c->client_fd = fd;
    c->up_fd = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c->up_fd < 0) {
      close(fd);
      c->client_fd = -1;
      return;
    }
    set_nonblock(c->client_fd);
    set_nonblock(c->up_fd);
    c->state = CONN_CONNECTING;
    c->c2u_len = c->c2u_off = 0;
    c->u2c_len = c->u2c_off = 0;
    c->start_ms = millis();

    int r =
        connect(c->up_fd, (struct sockaddr *)&s_upstream, sizeof(s_upstream));
    if (r < 0 && errno != EINPROGRESS) {
      conn_close(c);
    }
    return;
  }
  /* No free slot: reject. */
  close(fd);
}

static void handle_connecting(tcp_conn *c) {
  int err = 0;
  socklen_t el = sizeof(err);
  if (getsockopt(c->up_fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err != 0) {
    conn_close(c);
    return;
  }
  c->state = CONN_RELAY; /* now wait for client data */
}

static void handle_relay_read_client(tcp_conn *c) {
  if (c->c2u_len < 2 && c->c2u_off == 0) {
    int r = try_read_full(c->client_fd, c->c2u, sizeof(c->c2u), &c->c2u_len);
    if (r <= 0) {
      conn_close(c);
      return;
    }
  }
  if (c->c2u_len >= 2 && c->c2u_off == 0) {
    /* we have (or may have) a full message when c2u_len == 2 + msglen */
    uint16_t msglen = (uint16_t)((c->c2u[0] << 8) | c->c2u[1]);
    if (msglen > TCP_MAX_MSG - 2) {
      conn_close(c);
      return;
    }
    int r = try_read_full(c->client_fd, c->c2u, 2 + msglen, &c->c2u_len);
    if (r <= 0) {
      conn_close(c);
      return;
    }
    /* Once fully read, this fd can stop being read until we flush it. */
  }
}

static void try_flush_c2u(tcp_conn *c) {
  if (c->c2u_off >= c->c2u_len)
    return;
  if (c->c2u_len < 2)
    return; /* need length prefix first */
  uint16_t msglen = (uint16_t)((c->c2u[0] << 8) | c->c2u[1]);
  if (c->c2u_len < (size_t)(2 + msglen))
    return;
  ssize_t n = send(c->up_fd, c->c2u + c->c2u_off, c->c2u_len - c->c2u_off, 0);
  if (n > 0)
    c->c2u_off += (size_t)n;
}

static void try_flush_u2c(tcp_conn *c) {
  if (c->u2c_off >= c->u2c_len)
    return;
  ssize_t n =
      send(c->client_fd, c->u2c + c->u2c_off, c->u2c_len - c->u2c_off, 0);
  if (n > 0)
    c->u2c_off += (size_t)n;
  if (c->u2c_off >= c->u2c_len)
    conn_close(c); /* one request per connection */
}

static void handle_relay_read_upstream(tcp_conn *c) {
  if (c->u2c_len == 0) {
    /* read length prefix + body */
    ssize_t n =
        recv(c->up_fd, c->u2c + c->u2c_len, sizeof(c->u2c) - c->u2c_len, 0);
    if (n <= 0) {
      conn_close(c);
      return;
    }
    c->u2c_len += (size_t)n;
    if (c->u2c_len >= 2) {
      uint16_t msglen = (uint16_t)((c->u2c[0] << 8) | c->u2c[1]);
      if (msglen > TCP_MAX_MSG - 2) {
        conn_close(c);
        return;
      }
      if (c->u2c_len < (size_t)(2 + msglen))
        return; /* need more */
    } else {
      return;
    }
  }
  try_flush_u2c(c);
}

void tcp_relay_poll(fd_set *rfds, fd_set *wfds) {
  if (s_listen >= 0 && FD_ISSET(s_listen, rfds))
    accept_client();

  uint32_t now = millis();
  for (int i = 0; i < TCP_MAX_CONN; i++) {
    tcp_conn *c = &s_conns[i];
    if (c->state == CONN_FREE)
      continue;

    if ((uint32_t)(now - c->start_ms) > TCP_IDLE_MS) {
      conn_close(c);
      continue;
    }

    if (c->state == CONN_CONNECTING) {
      if (c->up_fd >= 0 &&
          (FD_ISSET(c->up_fd, wfds) || FD_ISSET(c->up_fd, rfds))) {
        handle_connecting(c);
      }
      continue;
    }

    /* CONN_RELAY */
    if (c->client_fd >= 0 && FD_ISSET(c->client_fd, rfds) && c->c2u_off == 0) {
      handle_relay_read_client(c);
    }
    if (c->state == CONN_FREE)
      continue;
    if (c->up_fd >= 0 && FD_ISSET(c->up_fd, wfds)) {
      try_flush_c2u(c);
    }
    if (c->up_fd >= 0 && FD_ISSET(c->up_fd, rfds) && c->c2u_len > 0 &&
        c->c2u_off >= c->c2u_len) {
      handle_relay_read_upstream(c);
    }
    if (c->state == CONN_FREE)
      continue;
    if (c->client_fd >= 0 && FD_ISSET(c->client_fd, wfds)) {
      try_flush_u2c(c);
    }
  }
}

int tcp_relay_active(void) {
  int n = 0;
  for (int i = 0; i < TCP_MAX_CONN; i++)
    if (s_conns[i].state != CONN_FREE)
      n++;
  return n;
}
