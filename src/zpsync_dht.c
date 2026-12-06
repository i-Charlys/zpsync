#include "zpsync_dht.h"
#include "zpsync_net.h"
#include "zpsync_zcv_validator.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

/* ── Zero-malloc Bencode Writer ─────────────────────────────────────────── */

static void benc_put_raw(zpsync_benc_writer_s *w, const void *data, size_t len) {
  if (w == NULL || w->err) return;
  if (w->len + len > w->cap) {
    w->err = -1;
    return;
  }
  memcpy(w->buf + w->len, data, len);
  w->len += len;
}

void zpsync_benc_writer_init(zpsync_benc_writer_s *w, uint8_t *buf, size_t cap) {
  w->buf = buf;
  w->cap = cap;
  w->len = 0;
  w->err = (buf == NULL) ? -1 : 0;
}

int zpsync_benc_write_int(zpsync_benc_writer_s *w, int64_t val) {
  char tmp[32];
  int n = snprintf(tmp, sizeof(tmp), "i%llde", (long long)val);
  if (n <= 0 || (size_t)n >= sizeof(tmp)) {
    w->err = -1;
    return -1;
  }
  benc_put_raw(w, tmp, (size_t)n);
  return w->err;
}

int zpsync_benc_write_bytes(zpsync_benc_writer_s *w, const uint8_t *data, size_t len) {
  char hdr[24];
  int n = snprintf(hdr, sizeof(hdr), "%zu:", len);
  if (n <= 0 || (size_t)n >= sizeof(hdr)) {
    w->err = -1;
    return -1;
  }
  benc_put_raw(w, hdr, (size_t)n);
  if (len > 0) benc_put_raw(w, data, len);
  return w->err;
}

int zpsync_benc_write_str(zpsync_benc_writer_s *w, const char *s) {
  if (s == NULL) return -1;
  return zpsync_benc_write_bytes(w, (const uint8_t *)s, strlen(s));
}

int zpsync_benc_begin_dict(zpsync_benc_writer_s *w) {
  benc_put_raw(w, "d", 1);
  return w->err;
}

int zpsync_benc_begin_list(zpsync_benc_writer_s *w) {
  benc_put_raw(w, "l", 1);
  return w->err;
}

int zpsync_benc_end(zpsync_benc_writer_s *w) {
  benc_put_raw(w, "e", 1);
  return w->err;
}

/* ── Zero-malloc Bencode Reader ─────────────────────────────────────────── */

void zpsync_benc_reader_init(zpsync_benc_reader_s *r, const uint8_t *buf, size_t len) {
  r->buf = buf;
  r->len = len;
  r->pos = 0;
}

int zpsync_benc_peek_type(const zpsync_benc_reader_s *r, zpsync_benc_type_e *out_type) {
  if (r == NULL || out_type == NULL || r->pos >= r->len) return -1;
  uint8_t c = r->buf[r->pos];
  if (c == 'i') {
    *out_type = ZPSYNC_BENC_INT;
    return 0;
  }
  if (c == 'l') {
    *out_type = ZPSYNC_BENC_LIST;
    return 0;
  }
  if (c == 'd') {
    *out_type = ZPSYNC_BENC_DICT;
    return 0;
  }
  if (c >= '0' && c <= '9') {
    *out_type = ZPSYNC_BENC_STR;
    return 0;
  }
  return -1;
}

int zpsync_benc_read_int(zpsync_benc_reader_s *r, int64_t *out_val) {
  if (r == NULL || out_val == NULL || r->pos >= r->len || r->buf[r->pos] != 'i') {
    return -1;
  }
  size_t p = r->pos + 1;
  bool neg = false;
  if (p < r->len && r->buf[p] == '-') {
    neg = true;
    ++p;
  }
  if (p >= r->len || r->buf[p] < '0' || r->buf[p] > '9') return -1;
  /* Reject leading zero unless "0" and reject "-0" per Bencode spec */
  if (r->buf[p] == '0' && p + 1U < r->len && r->buf[p + 1U] != 'e') return -1;
  if (neg && r->buf[p] == '0') return -1;
  uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1ULL) : (uint64_t)INT64_MAX;
  uint64_t acc = 0;
  while (p < r->len && r->buf[p] >= '0' && r->buf[p] <= '9') {
    uint64_t d = (uint64_t)(r->buf[p] - '0');
    if (acc > (limit - d) / 10ULL) return -1;
    acc = acc * 10ULL + d;
    ++p;
  }
  if (p >= r->len || r->buf[p] != 'e') return -1;
  r->pos = p + 1;
  if (neg && acc == ((uint64_t)INT64_MAX + 1ULL)) {
    *out_val = INT64_MIN;
  } else {
    *out_val = neg ? -(int64_t)acc : (int64_t)acc;
  }
  return 0;
}

int zpsync_benc_read_bytes(zpsync_benc_reader_s *r, const uint8_t **out_ptr,
                           size_t *out_len) {
  if (r == NULL || out_ptr == NULL || out_len == NULL || r->pos >= r->len) {
    return -1;
  }
  size_t p = r->pos;
  if (r->buf[p] < '0' || r->buf[p] > '9') return -1;
  size_t slen = 0;
  while (p < r->len && r->buf[p] >= '0' && r->buf[p] <= '9') {
    slen = slen * 10U + (size_t)(r->buf[p] - '0');
    if (slen > r->len) return -1;
    ++p;
  }
  if (p >= r->len || r->buf[p] != ':') return -1;
  ++p;
  if (p + slen > r->len) return -1;
  *out_ptr = r->buf + p;
  *out_len = slen;
  r->pos = p + slen;
  return 0;
}

static int benc_skip_depth(zpsync_benc_reader_s *r, int depth) {
  if (r == NULL || r->pos >= r->len || depth > 32) return -1;
  uint8_t c = r->buf[r->pos];
  if (c == 'i') {
    int64_t dummy = 0;
    return zpsync_benc_read_int(r, &dummy);
  }
  if (c >= '0' && c <= '9') {
    const uint8_t *p = NULL;
    size_t l = 0;
    return zpsync_benc_read_bytes(r, &p, &l);
  }
  if (c == 'l' || c == 'd') {
    ++r->pos;
    while (r->pos < r->len && r->buf[r->pos] != 'e') {
      if (benc_skip_depth(r, depth + 1) != 0) return -1;
    }
    if (r->pos >= r->len || r->buf[r->pos] != 'e') return -1;
    ++r->pos;
    return 0;
  }
  return -1;
}

int zpsync_benc_skip(zpsync_benc_reader_s *r) {
  return benc_skip_depth(r, 0);
}

/* ── KRPC Encoders ──────────────────────────────────────────────────────── */

int zpsync_dht_encode_ping(const uint8_t tx_id[2],
                           const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                           uint8_t *out_buf, size_t max_len) {
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "ping");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

int zpsync_dht_encode_find_node(const uint8_t tx_id[2],
                                const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                const uint8_t target[ZPSYNC_DHT_NODE_ID_BYTES],
                                uint8_t *out_buf, size_t max_len) {
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "target");
  zpsync_benc_write_bytes(&w, target, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "find_node");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

int zpsync_dht_encode_get_peers(const uint8_t tx_id[2],
                                const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                const uint8_t info_hash[ZPSYNC_DHT_NODE_ID_BYTES],
                                uint8_t *out_buf, size_t max_len) {
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "info_hash");
  zpsync_benc_write_bytes(&w, info_hash, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "get_peers");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

int zpsync_dht_encode_announce_peer_ex(const uint8_t tx_id[2],
                                       const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                       const uint8_t info_hash[ZPSYNC_DHT_NODE_ID_BYTES],
                                       uint16_t port, bool implied_port,
                                       const uint8_t *token, size_t token_len,
                                       uint8_t *out_buf, size_t max_len) {
  if (token == NULL || token_len == 0) return -1;
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "implied_port");
  zpsync_benc_write_int(&w, (implied_port || port == 0) ? 1 : 0);
  zpsync_benc_write_str(&w, "info_hash");
  zpsync_benc_write_bytes(&w, info_hash, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "port");
  zpsync_benc_write_int(&w, (int64_t)port);
  zpsync_benc_write_str(&w, "token");
  zpsync_benc_write_bytes(&w, token, token_len);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "announce_peer");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

int zpsync_dht_encode_announce_peer(const uint8_t tx_id[2],
                                    const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                    const uint8_t info_hash[ZPSYNC_DHT_NODE_ID_BYTES],
                                    uint16_t port, const uint8_t *token,
                                    size_t token_len, uint8_t *out_buf,
                                    size_t max_len) {
  return zpsync_dht_encode_announce_peer_ex(tx_id, self_id, info_hash, port,
                                            port == 0, token, token_len,
                                            out_buf, max_len);
}

int zpsync_dht_encode_bep44_get(const uint8_t tx_id[2],
                                const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                const uint8_t target[ZPSYNC_DHT_NODE_ID_BYTES],
                                uint8_t *out_buf, size_t max_len) {
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "target");
  zpsync_benc_write_bytes(&w, target, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "get");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

int zpsync_dht_encode_bep44_put_imm(const uint8_t tx_id[2],
                                    const uint8_t self_id[ZPSYNC_DHT_NODE_ID_BYTES],
                                    const uint8_t *token, size_t token_len,
                                    const uint8_t *value, size_t value_len,
                                    uint8_t *out_buf, size_t max_len) {
  if (token == NULL || token_len == 0 || value == NULL || value_len == 0) {
    return -1;
  }
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, out_buf, max_len);
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "a");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "id");
  zpsync_benc_write_bytes(&w, self_id, ZPSYNC_DHT_NODE_ID_BYTES);
  zpsync_benc_write_str(&w, "token");
  zpsync_benc_write_bytes(&w, token, token_len);
  zpsync_benc_write_str(&w, "v");
  zpsync_benc_write_bytes(&w, value, value_len);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_write_str(&w, "put");
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_bytes(&w, tx_id, 2);
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "q");
  zpsync_benc_end(&w);
  return w.err == 0 ? (int)w.len : -1;
}

uint32_t zpsync_dht_common_prefix_bits(const uint8_t a[ZPSYNC_DHT_NODE_ID_BYTES],
                                       const uint8_t b[ZPSYNC_DHT_NODE_ID_BYTES]) {
  uint32_t bits = 0U;
  for (size_t i = 0; i < ZPSYNC_DHT_NODE_ID_BYTES; ++i) {
    uint8_t x = (uint8_t)(a[i] ^ b[i]);
    if (x == 0U) {
      bits += 8U;
    } else {
      for (int bpos = 7; bpos >= 0; --bpos) {
        if ((x & (1U << bpos)) != 0U) return bits;
        ++bits;
      }
    }
  }
  return bits;
}

int zpsync_dht_xor_cmp(const uint8_t target[ZPSYNC_DHT_NODE_ID_BYTES],
                       const uint8_t a[ZPSYNC_DHT_NODE_ID_BYTES],
                       const uint8_t b[ZPSYNC_DHT_NODE_ID_BYTES]) {
  for (size_t i = 0; i < ZPSYNC_DHT_NODE_ID_BYTES; ++i) {
    uint8_t da = (uint8_t)(target[i] ^ a[i]);
    uint8_t db = (uint8_t)(target[i] ^ b[i]);
    if (da < db) return -1;
    if (da > db) return 1;
  }
  return 0;
}

/* ── KRPC Reply Decoder ─────────────────────────────────────────────────── */

static bool key_eq(const uint8_t *k, size_t klen, const char *lit) {
  size_t llen = strlen(lit);
  return klen == llen && memcmp(k, lit, llen) == 0;
}

static int parse_r_dict(zpsync_benc_reader_s *r, zpsync_dht_reply_s *rep) {
  if (r->pos >= r->len || r->buf[r->pos] != 'd') return -1;
  ++r->pos;
  while (r->pos < r->len && r->buf[r->pos] != 'e') {
    const uint8_t *k = NULL;
    size_t klen = 0;
    if (zpsync_benc_read_bytes(r, &k, &klen) != 0) return -1;

    if (key_eq(k, klen, "id")) {
      const uint8_t *v = NULL;
      size_t vlen = 0;
      if (zpsync_benc_read_bytes(r, &v, &vlen) != 0) return -1;
      if (vlen == ZPSYNC_DHT_NODE_ID_BYTES) {
        memcpy(rep->sender_id, v, ZPSYNC_DHT_NODE_ID_BYTES);
        rep->has_sender_id = 1;
      }
    } else if (key_eq(k, klen, "token")) {
      const uint8_t *v = NULL;
      size_t vlen = 0;
      if (zpsync_benc_read_bytes(r, &v, &vlen) != 0) return -1;
      if (vlen <= ZPSYNC_DHT_MAX_TOKEN_LEN) {
        memcpy(rep->token, v, vlen);
        rep->token_len = vlen;
      }
    } else if (key_eq(k, klen, "nodes")) {
      const uint8_t *v = NULL;
      size_t vlen = 0;
      if (zpsync_benc_read_bytes(r, &v, &vlen) != 0) return -1;
      for (size_t off = 0; off + 26U <= vlen && rep->node_count < ZPSYNC_DHT_MAX_NODES;
           off += 26U) {
        zpsync_dht_node_s *nd = &rep->nodes[rep->node_count++];
        memcpy(nd->id, v + off, 20);
        memcpy(nd->ip, v + off + 20, 4);
        nd->port = (uint16_t)(((uint16_t)v[off + 24] << 8) | (uint16_t)v[off + 25]);
      }
    } else if (key_eq(k, klen, "values")) {
      if (r->pos >= r->len || r->buf[r->pos] != 'l') {
        if (zpsync_benc_skip(r) != 0) return -1;
      } else {
        ++r->pos;
        while (r->pos < r->len && r->buf[r->pos] != 'e') {
          const uint8_t *v = NULL;
          size_t vlen = 0;
          if (zpsync_benc_read_bytes(r, &v, &vlen) != 0) return -1;
          if (vlen == 6U && rep->peer_count < ZPSYNC_DHT_MAX_PEERS) {
            zpsync_dht_peer_s *pr = &rep->peers[rep->peer_count++];
            memcpy(pr->ip, v, 4);
            pr->port = (uint16_t)(((uint16_t)v[4] << 8) | (uint16_t)v[5]);
          }
        }
        if (r->pos >= r->len || r->buf[r->pos] != 'e') return -1;
        ++r->pos;
      }
    } else if (key_eq(k, klen, "v")) {
      zpsync_benc_type_e tp = ZPSYNC_BENC_INT;
      if (zpsync_benc_peek_type(r, &tp) == 0 && tp == ZPSYNC_BENC_STR) {
        const uint8_t *v = NULL;
        size_t vlen = 0;
        if (zpsync_benc_read_bytes(r, &v, &vlen) != 0) return -1;
        if (vlen <= sizeof(rep->bep44_v)) {
          memcpy(rep->bep44_v, v, vlen);
          rep->bep44_v_len = vlen;
        }
      } else {
        if (zpsync_benc_skip(r) != 0) return -1;
      }
    } else {
      if (zpsync_benc_skip(r) != 0) return -1;
    }
  }
  if (r->pos >= r->len || r->buf[r->pos] != 'e') return -1;
  ++r->pos;
  return 0;
}

int zpsync_dht_decode_reply(const uint8_t *pkt, size_t pkt_len,
                            zpsync_dht_reply_s *out_reply) {
  if (out_reply == NULL) return -1;
  if (zpsync_zcv_validate_krpc_bencode(pkt, pkt_len) != ZPSYNC_ZCV_OK) {
    return -1;
  }
  memset(out_reply, 0, sizeof(*out_reply));

  zpsync_benc_reader_s r;
  zpsync_benc_reader_init(&r, pkt, pkt_len);
  if (r.buf[r.pos] != 'd') return -1;
  ++r.pos;

  while (r.pos < r.len && r.buf[r.pos] != 'e') {
    const uint8_t *k = NULL;
    size_t klen = 0;
    if (zpsync_benc_read_bytes(&r, &k, &klen) != 0) return -1;

    if (key_eq(k, klen, "t")) {
      const uint8_t *v = NULL;
      size_t vlen = 0;
      if (zpsync_benc_read_bytes(&r, &v, &vlen) != 0) return -1;
      if (vlen <= sizeof(out_reply->tx_id)) {
        memcpy(out_reply->tx_id, v, vlen);
        out_reply->tx_id_len = vlen;
      }
    } else if (key_eq(k, klen, "y")) {
      const uint8_t *v = NULL;
      size_t vlen = 0;
      if (zpsync_benc_read_bytes(&r, &v, &vlen) != 0) return -1;
      if (vlen == 1 && v[0] == 'r') out_reply->is_response = 1;
      if (vlen == 1 && v[0] == 'e') out_reply->is_error = 1;
    } else if (key_eq(k, klen, "r")) {
      if (parse_r_dict(&r, out_reply) != 0) return -1;
    } else {
      if (zpsync_benc_skip(&r) != 0) return -1;
    }
  }
  if (r.pos >= r.len || r.buf[r.pos] != 'e') return -1;
  return out_reply->is_response ? 0 : -1;
}

/* ── Mainline DHT Iterative Rendezvous ──────────────────────────────────── */

typedef struct {
  const char *host;
  uint16_t port;
} zpsync_dht_bootstrap_s;

static const zpsync_dht_bootstrap_s DHT_BOOTSTRAPS[] = {
    {"router.bittorrent.com", 6881U},
    {"dht.transmissionbt.com", 6881U},
    {"dht.libtorrent.org", 25401U},
    {"router.utorrent.com", 6881U},
};

static bool is_visited(const zpsync_dht_ctx_s *ctx, const uint8_t ip[4],
                       uint16_t port) {
  for (size_t i = 0; i < ctx->visited_count; ++i) {
    if (ctx->visited[i].port == port &&
        memcmp(ctx->visited[i].ip, ip, 4) == 0) {
      return true;
    }
  }
  return false;
}

static void mark_visited(zpsync_dht_ctx_s *ctx, const uint8_t ip[4],
                         uint16_t port) {
  if (is_visited(ctx, ip, port)) return;
  size_t idx = ctx->visited_head;
  memcpy(ctx->visited[idx].ip, ip, 4);
  ctx->visited[idx].port = port;
  ctx->visited_head = (idx + 1U) % ZPSYNC_DHT_MAX_VISITED;
  if (ctx->visited_count < ZPSYNC_DHT_MAX_VISITED) {
    ++ctx->visited_count;
  }
}

static bool is_valid_public_ipv4(const uint8_t ip[4]) {
  if (ip[0] == 0U || ip[0] == 10U || ip[0] == 127U) return false;
  if (ip[0] == 100U && (ip[1] & 0xC0U) == 64U) return false; /* CGNAT 100.64/10 */
  if (ip[0] == 169U && ip[1] == 254U) return false;
  if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) return false;
  if (ip[0] == 192U && ip[1] == 168U) return false;
  if (ip[0] >= 224U) return false; /* multicast + reserved */
  return true;
}

static bool is_bootstrap_ip(const zpsync_dht_ctx_s *ctx, const uint8_t ip[4],
                            uint16_t port) {
  for (size_t i = 0; i < ctx->bootstrap_count; ++i) {
    if (ctx->bootstraps[i].port == port &&
        memcmp(ctx->bootstraps[i].ip, ip, 4) == 0) {
      return true;
    }
  }
  return false;
}

static void insert_frontier_node(zpsync_dht_ctx_s *ctx, const uint8_t target[20],
                                 const zpsync_dht_node_s *cand,
                                 bool check_sybil) {
  if (cand->port == 0 || !is_valid_public_ipv4(cand->ip) ||
      is_visited(ctx, cand->ip, cand->port)) {
    return;
  }
  if (check_sybil && zpsync_dht_common_prefix_bits(target, cand->id) > 36U) {
    ++ctx->sybils_filtered;
    return;
  }
  size_t subnet_cnt = 0;
  for (size_t i = 0; i < ctx->frontier_count; ++i) {
    if (ctx->frontier[i].port == cand->port &&
        memcmp(ctx->frontier[i].ip, cand->ip, 4) == 0) {
      return;
    }
    if (memcmp(ctx->frontier[i].ip, cand->ip, 3) == 0) {
      ++subnet_cnt;
    }
  }
  if (subnet_cnt >= 2U) return;

  size_t pos = ctx->frontier_count;
  while (pos > 0 &&
         zpsync_dht_xor_cmp(target, cand->id, ctx->frontier[pos - 1U].id) < 0) {
    --pos;
  }
  if (pos >= ZPSYNC_DHT_MAX_FRONTIER) return;
  size_t new_cnt = (ctx->frontier_count < ZPSYNC_DHT_MAX_FRONTIER)
                       ? (ctx->frontier_count + 1U)
                       : ZPSYNC_DHT_MAX_FRONTIER;
  for (size_t i = new_cnt - 1U; i > pos; --i) {
    ctx->frontier[i] = ctx->frontier[i - 1U];
  }
  ctx->frontier[pos] = *cand;
  ctx->frontier_count = new_cnt;
}

static void seed_bootstraps(zpsync_dht_ctx_s *ctx) {
  const uint8_t *target = ctx->info_hashes[ctx->active_target_idx];
  for (size_t i = 0; i < ctx->bootstrap_count; ++i) {
    insert_frontier_node(ctx, target, &ctx->bootstraps[i], false);
  }
}

static bool add_unique_peer(zpsync_dht_peer_s *peers, size_t *count, size_t max_peers,
                            const zpsync_dht_peer_s *cand) {
  if (cand->port == 0 || !is_valid_public_ipv4(cand->ip)) return false;
  for (size_t i = 0; i < *count; ++i) {
    if (memcmp(peers[i].ip, cand->ip, 4) == 0 && peers[i].port == cand->port) {
      return false;
    }
  }
  if (*count >= max_peers) {
    /* LRU ring eviction: drop oldest peer so late-arriving real peers aren't starved */
    if (max_peers > 1U) {
      memmove(&peers[0], &peers[1], (max_peers - 1U) * sizeof(peers[0]));
    }
    peers[max_peers - 1U] = *cand;
    return true;
  }
  peers[(*count)++] = *cand;
  return true;
}

static zpsync_dht_responder_s *insert_sorted_responder(
    zpsync_dht_ctx_s *ctx, const uint8_t target[ZPSYNC_DHT_NODE_ID_BYTES],
    const uint8_t node_id[ZPSYNC_DHT_NODE_ID_BYTES], const uint8_t ip[4],
    uint16_t port, const uint8_t *token, size_t token_len, uint64_t now_ms) {
  if (token_len == 0 || port == 0 || !is_valid_public_ipv4(ip)) return NULL;
  if (!is_bootstrap_ip(ctx, ip, port) &&
      zpsync_dht_common_prefix_bits(target, node_id) > 36U) {
    ++ctx->sybils_filtered;
    return NULL;
  }
  uint8_t prev_announced = 0U;
  uint64_t prev_ann_ms = 0ULL;
  size_t existing_idx = (size_t)-1;
  size_t subnet_cnt = 0;
  for (size_t i = 0; i < ctx->responder_count; ++i) {
    if (memcmp(ctx->responders[i].ip, ip, 4) == 0 &&
        ctx->responders[i].port == port) {
      existing_idx = i;
      prev_announced = ctx->responders[i].announced;
      prev_ann_ms = ctx->responders[i].last_announce_ms;
    } else if (memcmp(ctx->responders[i].ip, ip, 3) == 0) {
      ++subnet_cnt;
    }
  }
  if (existing_idx != (size_t)-1) {
    /* Remove and re-insert sorted so updated node_id keeps invariant */
    if (existing_idx + 1U < ctx->responder_count) {
      memmove(&ctx->responders[existing_idx], &ctx->responders[existing_idx + 1U],
              (ctx->responder_count - existing_idx - 1U) * sizeof(ctx->responders[0]));
    }
    --ctx->responder_count;
  } else if (subnet_cnt >= 2U) {
    return NULL;
  }

  size_t pos = ctx->responder_count;
  while (pos > 0 &&
         zpsync_dht_xor_cmp(target, node_id,
                            ctx->responders[pos - 1U].node_id) < 0) {
    --pos;
  }
  if (pos >= ZPSYNC_DHT_MAX_RESPONDERS) return NULL;
  size_t new_cnt = (ctx->responder_count < ZPSYNC_DHT_MAX_RESPONDERS)
                       ? (ctx->responder_count + 1U)
                       : ZPSYNC_DHT_MAX_RESPONDERS;
  for (size_t i = new_cnt - 1U; i > pos; --i) {
    ctx->responders[i] = ctx->responders[i - 1U];
  }
  memset(&ctx->responders[pos], 0, sizeof(ctx->responders[pos]));
  memcpy(ctx->responders[pos].node_id, node_id, ZPSYNC_DHT_NODE_ID_BYTES);
  memcpy(ctx->responders[pos].ip, ip, 4);
  ctx->responders[pos].port = port;
  memcpy(ctx->responders[pos].token, token, token_len);
  ctx->responders[pos].token_len = token_len;
  ctx->responders[pos].announced = prev_announced;
  ctx->responders[pos].last_announce_ms = prev_ann_ms;
  ctx->responders[pos].last_query_ms = now_ms;
  ctx->responder_count = new_cnt;
  return &ctx->responders[pos];
}

static void send_get_peers_one(zpsync_dht_ctx_s *ctx, const uint8_t ip[4],
                               uint16_t port, size_t hash_idx) {
  uint8_t addr16[16] = {0};
  memcpy(addr16, ip, 4);
  uint8_t pkt[256];
  uint8_t tx_id[2] = {(uint8_t)('0' + hash_idx),
                      (uint8_t)(ctx->tx_seq & 0xFFU)};
  ++ctx->tx_seq;
  int len = zpsync_dht_encode_get_peers(tx_id, ctx->self_id,
                                        ctx->info_hashes[hash_idx], pkt,
                                        sizeof(pkt));
  if (len > 0 &&
      zpsync_udp_sendto(ctx->sock, 4, addr16, port, pkt, (size_t)len) > 0) {
    ++ctx->queries_sent;
  }
}

static void send_announce_one(zpsync_dht_ctx_s *ctx,
                              zpsync_dht_responder_s *resp, size_t hash_idx,
                              uint64_t now_ms) {
  if (ctx->local_announce_port == 0 || resp->token_len == 0) return;
  bool use_implied = (ctx->owns_sock == 0);
  uint8_t apkt[256];
  uint8_t tx_id[2] = {(uint8_t)('a' + hash_idx),
                      (uint8_t)(ctx->tx_seq & 0xFFU)};
  ++ctx->tx_seq;
  int alen = zpsync_dht_encode_announce_peer_ex(
      tx_id, ctx->self_id, ctx->info_hashes[hash_idx], ctx->local_announce_port,
      use_implied, resp->token, resp->token_len, apkt, sizeof(apkt));
  if (alen > 0) {
    uint8_t addr16[16] = {0};
    memcpy(addr16, resp->ip, 4);
    if (zpsync_udp_sendto(ctx->sock, 4, addr16, resp->port, apkt,
                          (size_t)alen) > 0) {
      resp->announced = 1U;
      resp->last_announce_ms = now_ms;
      ++ctx->announces_sent;
    }
  }
}

static int dht_init_common(zpsync_dht_ctx_s *ctx, zpsync_sock_t shared_sock,
                           bool take_ownership, const uint8_t *secret,
                           size_t secret_len, uint16_t local_announce_port,
                           uint64_t utc_now_s, const uint8_t *opt_self_ip,
                           uint16_t opt_self_port) {
  if (ctx == NULL || secret == NULL || secret_len == 0) return -1;
  memset(ctx, 0, sizeof(*ctx));
  ctx->sock = ZPSYNC_INVALID_SOCK;
  ctx->owns_sock = take_ownership ? 1U : 0U;
  ctx->active_target_idx = 1U;
  ctx->local_announce_port = local_announce_port;
  ctx->utc_now_s = utc_now_s;
  ctx->tx_seq = 1;

  if (opt_self_ip != NULL && opt_self_port > 0) {
    ctx->has_self_filter = 1;
    memcpy(ctx->self_public_ip, opt_self_ip, 4);
    ctx->self_public_port = opt_self_port;
  }

  if (zpsync_random_bytes(ctx->self_id, sizeof(ctx->self_id)) != 0) {
    /* Fallback to time/stack entropy — NEVER publish SHA1(secret) */
    uint64_t ent[2] = {zpsync_now_ms(), (uint64_t)(uintptr_t)ctx ^ utc_now_s};
    zpsync_sha1((const uint8_t *)ent, sizeof(ent), ctx->self_id);
  }

  uint64_t hour = utc_now_s / 3600ULL;
  zpsync_derive_dht_node_id(secret, secret_len, hour > 0 ? hour - 1ULL : 0ULL,
                            ctx->info_hashes[0]);
  zpsync_derive_dht_node_id(secret, secret_len, hour, ctx->info_hashes[1]);
  zpsync_derive_dht_node_id(secret, secret_len, hour + 1ULL,
                            ctx->info_hashes[2]);

  if (take_ownership) {
    ctx->sock = zpsync_udp_open(4, 0, false, true, NULL);
    if (ctx->sock == ZPSYNC_INVALID_SOCK) return -1;
  } else {
    if (shared_sock == ZPSYNC_INVALID_SOCK) return -1;
    ctx->sock = shared_sock;
  }

  const uint8_t *target = ctx->info_hashes[ctx->active_target_idx];
  for (size_t i = 0; i < sizeof(DHT_BOOTSTRAPS) / sizeof(DHT_BOOTSTRAPS[0]); ++i) {
    uint8_t fam = 0;
    uint8_t addr[16];
    if (zpsync_resolve_host(DHT_BOOTSTRAPS[i].host, 4, &fam, addr) == 0 &&
        fam == 4 && ctx->bootstrap_count < ZPSYNC_DHT_MAX_BOOTSTRAPS) {
      zpsync_dht_node_s *bs = &ctx->bootstraps[ctx->bootstrap_count++];
      memset(bs, 0, sizeof(*bs));
      /* Assign deterministic synthetic distance so bootstraps sit at tail (0 bits match) */
      for (size_t b = 0; b < ZPSYNC_DHT_NODE_ID_BYTES; ++b) {
        bs->id[b] = (uint8_t)(target[b] ^ 0xFFU);
      }
      memcpy(bs->ip, addr, 4);
      bs->port = DHT_BOOTSTRAPS[i].port;
    }
  }
  if (ctx->bootstrap_count == 0) {
    if (ctx->owns_sock) zpsync_sock_close(ctx->sock);
    ctx->sock = ZPSYNC_INVALID_SOCK;
    return -1;
  }
  ctx->last_reply_ms = zpsync_now_ms();
  seed_bootstraps(ctx);
  return 0;
}

int zpsync_dht_ctx_init(zpsync_dht_ctx_s *ctx, const uint8_t *secret,
                        size_t secret_len, uint16_t local_announce_port,
                        uint64_t utc_now_s, const uint8_t *opt_self_ip,
                        uint16_t opt_self_port) {
  return dht_init_common(ctx, ZPSYNC_INVALID_SOCK, true, secret, secret_len,
                         local_announce_port, utc_now_s, opt_self_ip,
                         opt_self_port);
}

int zpsync_dht_ctx_init_on_sock(zpsync_dht_ctx_s *ctx, zpsync_sock_t shared_sock,
                                const uint8_t *secret, size_t secret_len,
                                uint16_t local_announce_port, uint64_t utc_now_s,
                                const uint8_t *opt_self_ip,
                                uint16_t opt_self_port) {
  return dht_init_common(ctx, shared_sock, false, secret, secret_len,
                         local_announce_port, utc_now_s, opt_self_ip,
                         opt_self_port);
}

int zpsync_dht_feed_packet(zpsync_dht_ctx_s *ctx, const uint8_t src_ip[4],
                           uint16_t src_port, const uint8_t *pkt, size_t pkt_len,
                           uint64_t now_ms, zpsync_dht_peer_s *out_new_peers,
                           size_t max_new_peers) {
  if (ctx == NULL ||
      zpsync_zcv_validate_krpc_bencode(pkt, pkt_len) != ZPSYNC_ZCV_OK) {
    return 0;
  }
  zpsync_dht_reply_s rep;
  if (zpsync_dht_decode_reply(pkt, pkt_len, &rep) != 0) return 0;

  ++ctx->replies_rx;
  ctx->last_reply_ms = now_ms;

  const size_t tidx = ctx->active_target_idx;
  const uint8_t *target = ctx->info_hashes[tidx];
  size_t new_count = 0;

  for (size_t p = 0; p < rep.peer_count; ++p) {
    const zpsync_dht_peer_s *cand = &rep.peers[p];
    if (ctx->has_self_filter &&
        memcmp(cand->ip, ctx->self_public_ip, 4) == 0 &&
        cand->port == ctx->self_public_port) {
      continue;
    }
    if (add_unique_peer(ctx->peers, &ctx->peer_count, ZPSYNC_DHT_MAX_PEERS, cand) &&
        out_new_peers != NULL && new_count < max_new_peers) {
      out_new_peers[new_count++] = *cand;
    }
  }

  /* Ignore routing updates whose tx_id belongs to a rotated target hash */
  bool same_target = (rep.tx_id_len >= 1U &&
                      (rep.tx_id[0] == (uint8_t)('0' + tidx) ||
                       rep.tx_id[0] == (uint8_t)('a' + tidx)));
  if (same_target) {
    for (size_t k = 0; k < rep.node_count; ++k) {
      insert_frontier_node(ctx, target, &rep.nodes[k], true);
    }
    if (rep.has_sender_id && rep.token_len > 0) {
      (void)insert_sorted_responder(ctx, target, rep.sender_id, src_ip, src_port,
                                    rep.token, rep.token_len, now_ms);
    }
    if (ctx->responder_count > 0) {
      ctx->best_prefix_bits =
          zpsync_dht_common_prefix_bits(target, ctx->responders[0].node_id);
      size_t top_k = ctx->responder_count < 8U ? ctx->responder_count : 8U;
      for (size_t i = 0; i < top_k; ++i) {
        if (!ctx->responders[i].announced) {
          send_announce_one(ctx, &ctx->responders[i], tidx, now_ms);
        }
      }
    }
  }
  return (int)new_count;
}

int zpsync_dht_ctx_step(zpsync_dht_ctx_s *ctx, uint64_t now_ms,
                        zpsync_dht_peer_s *out_new_peers, size_t max_new_peers) {
  if (ctx == NULL || ctx->sock == ZPSYNC_INVALID_SOCK) return -1;

  /* Near UTC hour boundary (+-5 min), alternate target between H and H-1/H+1 every 6s */
  uint64_t in_hour_s = ctx->utc_now_s % 3600ULL;
  if (ctx->peer_count == 0 && (in_hour_s < 300ULL || in_hour_s >= 3300ULL)) {
    if (ctx->last_target_switch_ms == 0) {
      ctx->last_target_switch_ms = now_ms;
    } else if (now_ms >= ctx->last_target_switch_ms + 6000ULL) {
      ctx->last_target_switch_ms = now_ms;
      uint8_t adj = (in_hour_s < 300ULL) ? 0U : 2U;
      ctx->active_target_idx = (ctx->active_target_idx == 1U) ? adj : 1U;
      ctx->frontier_count = 0;
      ctx->responder_count = 0;
      ctx->visited_count = 0;
      ctx->visited_head = 0;
      ctx->best_prefix_bits = 0;
      const uint8_t *ntarget = ctx->info_hashes[ctx->active_target_idx];
      for (size_t i = 0; i < ctx->bootstrap_count; ++i) {
        for (size_t b = 0; b < ZPSYNC_DHT_NODE_ID_BYTES; ++b) {
          ctx->bootstraps[i].id[b] = (uint8_t)(ntarget[b] ^ 0xFFU);
        }
      }
      seed_bootstraps(ctx);
    }
  }

  const size_t tidx = ctx->active_target_idx;

  /* 1. Iterative Kademlia crawl: pop up to 6 closest unqueried nodes every 40 ms */
  if (ctx->frontier_count > 0 &&
      (ctx->last_burst_ms == 0 || now_ms >= ctx->last_burst_ms + 40ULL)) {
    ctx->last_burst_ms = now_ms;
    size_t batch = ctx->frontier_count < 6U ? ctx->frontier_count : 6U;
    for (size_t b = 0; b < batch; ++b) {
      zpsync_dht_node_s nd = ctx->frontier[0];
      if (ctx->frontier_count > 1U) {
        memmove(&ctx->frontier[0], &ctx->frontier[1],
                (ctx->frontier_count - 1U) * sizeof(ctx->frontier[0]));
      }
      --ctx->frontier_count;
      mark_visited(ctx, nd.ip, nd.port);
      send_get_peers_one(ctx, nd.ip, nd.port, tidx);
    }
  }

  /* 2. Drain pending KRPC replies only when owning a dedicated socket */
  size_t new_count = 0;
  if (ctx->owns_sock) {
    for (int drain = 0; drain < 256; ++drain) {
      uint8_t rx[ZPSYNC_DHT_MAX_PACKET];
      uint8_t src_fam = 0;
      uint8_t src_ip[16];
      uint16_t src_port = 0;
      int n = zpsync_udp_recvfrom(ctx->sock, &src_fam, src_ip, &src_port, rx, sizeof(rx));
      if (n < 0) break;
      if (n == 0 || src_fam != 4) continue;
      zpsync_dht_peer_s *dst =
          (out_new_peers != NULL && new_count < max_new_peers)
              ? (out_new_peers + new_count)
              : NULL;
      size_t cap = (dst != NULL) ? (max_new_peers - new_count) : 0U;
      int added = zpsync_dht_feed_packet(ctx, src_ip, src_port, rx, (size_t)n,
                                         now_ms, dst, cap);
      if (added > 0) new_count += (size_t)added;
    }
  }

  /* 3. Periodic re-query every 1500 ms on closest 8 responders (or re-seed bootstraps) */
  if (ctx->last_requery_ms == 0 || now_ms >= ctx->last_requery_ms + 1500ULL) {
    ctx->last_requery_ms = now_ms;
    if (ctx->responder_count > 0 && now_ms < ctx->last_reply_ms + 8000ULL) {
      size_t limit = ctx->responder_count < 8U ? ctx->responder_count : 8U;
      for (size_t i = 0; i < limit; ++i) {
        if (now_ms >= ctx->responders[i].last_query_ms + 1000ULL) {
          send_get_peers_one(ctx, ctx->responders[i].ip, ctx->responders[i].port,
                             tidx);
          ctx->responders[i].last_query_ms = now_ms;
        }
        if (ctx->responders[i].last_announce_ms == 0 ||
            now_ms >= ctx->responders[i].last_announce_ms + 15000ULL) {
          send_announce_one(ctx, &ctx->responders[i], tidx, now_ms);
        }
      }
    } else if (ctx->frontier_count == 0) {
      ctx->visited_count = 0;
      ctx->visited_head = 0;
      seed_bootstraps(ctx);
    }
  }

  return (int)new_count;
}

void zpsync_dht_ctx_close(zpsync_dht_ctx_s *ctx) {
  if (ctx == NULL) return;
  if (ctx->owns_sock && ctx->sock != ZPSYNC_INVALID_SOCK) {
    zpsync_sock_close(ctx->sock);
  }
  ctx->sock = ZPSYNC_INVALID_SOCK;
}

int zpsync_dht_rendezvous(const uint8_t *secret, size_t secret_len,
                          uint16_t local_announce_port, uint64_t utc_now_s,
                          uint32_t timeout_ms, zpsync_dht_peer_s *out_peers,
                          size_t max_peers) {
  if (secret == NULL || secret_len == 0 || out_peers == NULL || max_peers == 0) {
    return -1;
  }

  zpsync_dht_ctx_s ctx;
  if (zpsync_dht_ctx_init(&ctx, secret, secret_len, local_announce_port, utc_now_s,
                          NULL, 0) != 0) {
    zpsync_dht_ctx_close(&ctx);
    return 0;
  }

  uint64_t t0 = zpsync_now_ms();
  uint64_t deadline = t0 + (timeout_ms > 0 ? timeout_ms : 4000U);
  while (zpsync_now_ms() < deadline) {
    uint64_t now = zpsync_now_ms();
    (void)zpsync_dht_ctx_step(&ctx, now, NULL, 0);
    if (ctx.best_prefix_bits >= 16U && ctx.peer_count > 0 && ctx.announces_sent > 0U) {
      break;
    }
    now = zpsync_now_ms();
    if (now >= deadline) break;
    uint32_t rem = (uint32_t)(deadline - now);
    uint32_t wait_ms = rem < 100U ? rem : 100U;
    uint8_t ready = 0;
    (void)zpsync_poll_readable(&ctx.sock, 1, wait_ms, &ready);
  }

  size_t copied = ctx.peer_count < max_peers ? ctx.peer_count : max_peers;
  for (size_t i = 0; i < copied; ++i) {
    out_peers[i] = ctx.peers[i];
  }
  zpsync_dht_ctx_close(&ctx);
  return (int)copied;
}
