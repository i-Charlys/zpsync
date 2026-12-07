#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "zpsync.h"
#include "zpsync_cruise.h"
#include "zpsync_dht.h"
#include "zpsync_punch.h"
#include "zpsync_sentinel.h"
#include "zpsync_stun.h"
#include "zpsync_zcv_validator.h"

#include <assert.h>
#include <stdio.h>
#include <string.h>

#if defined(_WIN32)
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

static uint32_t xorshift32(uint32_t *state) {
  uint32_t x = *state;
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  *state = x;
  return x;
}

static void write_be16(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void write_be32(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

/* ── 1. STUN Binding Response Tests (Valid + 10,000+ Adversarial) ────────── */

static void test_stun_zcv(void) {
  const uint8_t tx_id[12] = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12};

  /* Valid IPv4 XOR-MAPPED-ADDRESS + padded unknown attribute (3B -> padded to 4B) */
  uint8_t valid_v4[40] = {
      0x01, 0x01, 0x00, 0x14, /* Binding Response, len 20 */
      0x21, 0x12, 0xA4, 0x42, /* Magic cookie */
      1,    2,    3,    4,    5, 6, 7, 8, 9, 10, 11, 12,
      0x80, 0x22, 0x00, 0x03, 'z', 'p', 's', 0x00, /* SOFTWARE len=3, padded=4 */
      0x00, 0x20, 0x00, 0x08, /* XOR-MAPPED-ADDRESS */
      0x00, 0x01, 0x80, 0x00, /* IPv4, xport */
      0xEA, 0x12, 0xD5, 0x47  /* 203.0.113.5:41234 */
  };

  assert(zpsync_zcv_validate_stun_binding_response(valid_v4, sizeof(valid_v4), tx_id) ==
         ZPSYNC_ZCV_OK);
  assert(zpsync_zcv_validate_stun_binding_response(valid_v4, sizeof(valid_v4), NULL) ==
         ZPSYNC_ZCV_OK);

  zpsync_mapped_addr_s mapped;
  assert(zpsync_stun_parse_binding_response(tx_id, valid_v4, sizeof(valid_v4), &mapped) == 0);
  assert(mapped.valid == 1 && mapped.family == 4 && mapped.port == 41234U);

  /* Valid IPv6 XOR-MAPPED-ADDRESS */
  uint8_t valid_v6[44];
  memset(valid_v6, 0, sizeof(valid_v6));
  write_be16(valid_v6, 0x0101U);
  write_be16(valid_v6 + 2, 24U);
  write_be32(valid_v6 + 4, ZPSYNC_STUN_MAGIC_COOKIE);
  memcpy(valid_v6 + 8, tx_id, 12);
  write_be16(valid_v6 + 20, 0x0020U);
  write_be16(valid_v6 + 22, 20U);
  valid_v6[25] = 0x02U;
  write_be16(valid_v6 + 26, (uint16_t)(50000U ^ (ZPSYNC_STUN_MAGIC_COOKIE >> 16)));
  uint8_t mask[16];
  write_be32(mask, ZPSYNC_STUN_MAGIC_COOKIE);
  memcpy(mask + 4, tx_id, 12);
  for (size_t i = 0; i < 16; ++i) {
    valid_v6[28 + i] = (uint8_t)((0x20U + (uint8_t)i) ^ mask[i]);
  }
  assert(zpsync_zcv_validate_stun_binding_response(valid_v6, sizeof(valid_v6), tx_id) ==
         ZPSYNC_ZCV_OK);
  assert(zpsync_stun_parse_binding_response(tx_id, valid_v6, sizeof(valid_v6), &mapped) == 0);
  assert(mapped.valid == 1 && mapped.family == 6 && mapped.port == 50000U);

  /* NULL / truncated checks */
  assert(zpsync_zcv_validate_stun_binding_response(NULL, 20, tx_id) == ZPSYNC_ZCV_ERR_NULL);
  for (size_t trunc = 0; trunc < sizeof(valid_v4); ++trunc) {
    zpsync_mapped_addr_s guard;
    memset(&guard, 0xA5, sizeof(guard));
    zpsync_mapped_addr_s expected = guard;
    assert(zpsync_zcv_validate_stun_binding_response(valid_v4, trunc, tx_id) !=
           ZPSYNC_ZCV_OK);
    assert(zpsync_stun_parse_binding_response(tx_id, valid_v4, trunc, &guard) != 0);
    assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
  }

  /* 10,200+ adversarial / corrupted / overflow STUN cases */
  uint32_t rng = 0x13572468U;
  size_t cases = 0;
  for (int i = 0; i < 10200; ++i) {
    uint8_t bad[64];
    size_t bad_len = sizeof(valid_v4);
    memcpy(bad, valid_v4, sizeof(valid_v4));

    int mode = i % 6;
    if (mode == 0) {
      /* Corrupt msg_type or cookie */
      if (i & 1) {
        bad[0] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
      } else {
        bad[4 + (xorshift32(&rng) % 4U)] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
      }
    } else if (mode == 1) {
      /* Corrupt tx_id */
      bad[8 + (xorshift32(&rng) % 12U)] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
    } else if (mode == 2) {
      /* Overflow msg_len beyond packet length */
      uint16_t ovf_len = (uint16_t)(sizeof(valid_v4) - 20U + 1U + (xorshift32(&rng) % 65000U));
      write_be16(bad + 2, ovf_len);
    } else if (mode == 3) {
      /* Truncate TLV attribute length inside msg_len */
      write_be16(bad + 22, (uint16_t)(17U + (xorshift32(&rng) % 500U)));
    } else if (mode == 4) {
      /* Trailing incomplete TLV header (1..3 bytes left inside msg_len) */
      size_t rem = 1U + (size_t)(xorshift32(&rng) % 3U);
      bad_len = sizeof(valid_v4) + rem;
      memset(bad + sizeof(valid_v4), 0x42, rem);
      write_be16(bad + 2, (uint16_t)(bad_len - 20U));
    } else {
      /* Random packet length < 20 */
      bad_len = xorshift32(&rng) % 20U;
    }

    zpsync_mapped_addr_s guard;
    memset(&guard, 0xA5, sizeof(guard));
    zpsync_mapped_addr_s expected = guard;
    assert(zpsync_zcv_validate_stun_binding_response(bad, bad_len, tx_id) !=
           ZPSYNC_ZCV_OK);
    assert(zpsync_stun_parse_binding_response(tx_id, bad, bad_len, &guard) != 0);
    assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    ++cases;
  }

  /* Regression: >375 STUN attributes (Gate 2 bug: bounded loop used to fail at 376+) */
  {
    /* 1. Valid Binding Response with 400 valid 4B attributes + XOR-MAPPED-ADDRESS */
    uint8_t many400[20U + 400U * 4U + 12U];
    write_be16(many400, 0x0101U);
    write_be16(many400 + 2U, (uint16_t)(400U * 4U + 12U));
    write_be32(many400 + 4U, ZPSYNC_STUN_MAGIC_COOKIE);
    memcpy(many400 + 8U, tx_id, 12U);
    for (size_t a = 0U; a < 400U; ++a) {
      size_t off = 20U + a * 4U;
      write_be16(many400 + off, 0x8023U);
      write_be16(many400 + off + 2U, 0U);
    }
    const uint8_t xma_v4[12] = {
        0x00U, 0x20U, 0x00U, 0x08U,
        0x00U, 0x01U, 0x80U, 0x00U,
        0xEAU, 0x12U, 0xD5U, 0x47U
    };
    memcpy(many400 + 20U + 400U * 4U, xma_v4, sizeof(xma_v4));
    assert(zpsync_zcv_validate_stun_binding_response(many400, sizeof(many400), tx_id) ==
           ZPSYNC_ZCV_OK);
    zpsync_mapped_addr_s m400;
    memset(&m400, 0, sizeof(m400));
    assert(zpsync_stun_parse_binding_response(tx_id, many400, sizeof(many400), &m400) == 0);
    const uint8_t exp_ip[4] = {203U, 0U, 113U, 5U};
    assert(m400.valid == 1U && m400.family == 4U && m400.port == 41234U);
    assert(memcmp(m400.addr, exp_ip, 4U) == 0);

    /* 2. Malformed: 375 valid 4B attributes + truncated attribute #376 (attr_len = 0xFFFF) */
    uint8_t bad376[20U + 375U * 4U + 4U];
    write_be16(bad376, 0x0101U);
    write_be16(bad376 + 2U, (uint16_t)(375U * 4U + 4U));
    write_be32(bad376 + 4U, ZPSYNC_STUN_MAGIC_COOKIE);
    memcpy(bad376 + 8U, tx_id, 12U);
    for (size_t a = 0U; a < 375U; ++a) {
      size_t off = 20U + a * 4U;
      write_be16(bad376 + off, 0x8023U);
      write_be16(bad376 + off + 2U, 0U);
    }
    write_be16(bad376 + 20U + 375U * 4U, 0x0020U);
    write_be16(bad376 + 20U + 375U * 4U + 2U, 0xFFFFU);
    zpsync_mapped_addr_s guard376;
    memset(&guard376, 0xA5, sizeof(guard376));
    zpsync_mapped_addr_s expected376 = guard376;
    assert(zpsync_zcv_validate_stun_binding_response(bad376, sizeof(bad376), tx_id) !=
           ZPSYNC_ZCV_OK);
    assert(zpsync_stun_parse_binding_response(tx_id, bad376, sizeof(bad376), &guard376) != 0);
    assert(memcmp(&guard376, &expected376, sizeof(guard376)) == 0);

    /* 3. Boundary: 16383 valid 4B attributes (msg_len = 65532) -> OK;
          msg_len = 65535 with trailing 3B stub -> rejected */
    static uint8_t max_stun[20U + 65535U];
    write_be16(max_stun, 0x0101U);
    write_be16(max_stun + 2U, 65532U);
    write_be32(max_stun + 4U, ZPSYNC_STUN_MAGIC_COOKIE);
    memcpy(max_stun + 8U, tx_id, 12U);
    for (size_t a = 0U; a < 16383U; ++a) {
      size_t off = 20U + a * 4U;
      write_be16(max_stun + off, 0x8023U);
      write_be16(max_stun + off + 2U, 0U);
    }
    assert(zpsync_zcv_validate_stun_binding_response(max_stun, 20U + 65532U, tx_id) ==
           ZPSYNC_ZCV_OK);

    write_be16(max_stun + 2U, 65535U);
    max_stun[20U + 65532U] = 0x80U;
    max_stun[20U + 65533U] = 0x23U;
    max_stun[20U + 65534U] = 0x00U;
    zpsync_mapped_addr_s guard_max;
    memset(&guard_max, 0xA5, sizeof(guard_max));
    zpsync_mapped_addr_s expected_max = guard_max;
    assert(zpsync_zcv_validate_stun_binding_response(max_stun, 20U + 65535U, tx_id) !=
           ZPSYNC_ZCV_OK);
    assert(zpsync_stun_parse_binding_response(tx_id, max_stun, 20U + 65535U, &guard_max) != 0);
    assert(memcmp(&guard_max, &expected_max, sizeof(guard_max)) == 0);
  }

  printf("[zcv] STUN: valid + %zu adversarial cases rejected (0 state mutations)\n",
         cases);
}

/* ── 2. Cruise Video Fragment Tests (Valid + 10,000+ Adversarial + RX Loop) ─ */

static void test_cruise_zcv(void) {
  assert(zpsync_zcv_validate_cruise_wire(NULL, 64) == ZPSYNC_ZCV_ERR_NULL);
  assert(zpsync_zcv_validate_cruise_plain(NULL, 64) == ZPSYNC_ZCV_ERR_NULL);

  /* Valid wire lengths 37..1216 */
  uint8_t wire_buf[ZPSYNC_ZCV_CRUISE_WIRE_MAX + 32U];
  memset(wire_buf, 0x55, sizeof(wire_buf));
  assert(zpsync_zcv_validate_cruise_wire(wire_buf, ZPSYNC_ZCV_CRUISE_WIRE_MIN) ==
         ZPSYNC_ZCV_OK);
  assert(zpsync_zcv_validate_cruise_wire(wire_buf, ZPSYNC_ZCV_CRUISE_WIRE_MAX) ==
         ZPSYNC_ZCV_OK);

  /* Valid plaintext across total_frags=1..64, data & parity & TAIL_LEN */
  uint8_t pt[ZPSYNC_CRUISE_HDR_BYTES + ZPSYNC_CRUISE_MTU];
  memset(pt, 0x33, sizeof(pt));
  for (uint16_t total = 1U; total <= ZPSYNC_CRUISE_MAX_FRAGS; ++total) {
    uint16_t tail = (uint16_t)(1U + (total * 17U) % ZPSYNC_CRUISE_MTU);
    pt[0] = 0x5AU;
    pt[1] = 0x56U;
    pt[2] = (uint8_t)(0x04U | (((tail >> 8) & 0x07U) << 4));
    pt[3] = (uint8_t)(tail & 0xFFU);
    write_be32(pt + 4, 42U);
    write_be16(pt + 8, (uint16_t)(total - 1U));
    write_be16(pt + 10, total);
    assert(zpsync_zcv_validate_cruise_plain(pt, 12U + tail) == ZPSYNC_ZCV_OK);

    /* Parity shard */
    pt[2] |= 0x02U;
    write_be16(pt + 8, (uint16_t)(total + (total % ZPSYNC_CRUISE_MAX_PARITY)));
    assert(zpsync_zcv_validate_cruise_plain(pt, 12U + ZPSYNC_CRUISE_MTU) ==
           ZPSYNC_ZCV_OK);
  }

  /* 10,500+ malformed / truncated / bit-flipped / out-of-range Cruise cases */
  uint32_t rng = 0x9E3779B9U;
  size_t cases = 0;
  for (int i = 0; i < 10500; ++i) {
    int mode = i % 7;
    if (mode == 0) {
      /* Wire too short (< 37) or too long (> 1216) */
      size_t wlen = (i & 1) ? (xorshift32(&rng) % ZPSYNC_ZCV_CRUISE_WIRE_MIN)
                            : (ZPSYNC_ZCV_CRUISE_WIRE_MAX + 1U + (xorshift32(&rng) % 64U));
      assert(zpsync_zcv_validate_cruise_wire(wire_buf, wlen) != ZPSYNC_ZCV_OK);
    } else {
      uint8_t bad_pt[ZPSYNC_CRUISE_HDR_BYTES + ZPSYNC_CRUISE_MTU + 16U];
      memset(bad_pt, 0, sizeof(bad_pt));
      bad_pt[0] = 0x5AU;
      bad_pt[1] = 0x56U;
      bad_pt[2] = 0x01U;
      write_be32(bad_pt + 4, 1U);
      write_be16(bad_pt + 8, 0U);
      write_be16(bad_pt + 10, 4U);
      size_t plen = 64U;

      if (mode == 1) {
        /* Truncated (< 12) or oversized (> 1192) */
        plen = (i & 1) ? (xorshift32(&rng) % 12U) : (1193U + (xorshift32(&rng) % 16U));
      } else if (mode == 2) {
        /* Bad magic */
        bad_pt[i & 1] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
      } else if (mode == 3) {
        /* total_frags == 0 or > 64 */
        uint16_t bad_tot = (i & 1) ? 0U : (uint16_t)(65U + (xorshift32(&rng) % 1000U));
        write_be16(bad_pt + 10, bad_tot);
      } else if (mode == 4) {
        /* Data frag_idx >= total_frags */
        uint16_t tot = (uint16_t)(1U + (xorshift32(&rng) % 64U));
        write_be16(bad_pt + 10, tot);
        write_be16(bad_pt + 8, (uint16_t)(tot + (xorshift32(&rng) % 100U)));
      } else if (mode == 5) {
        /* Parity flag set with frag_idx < total or frag_idx - total >= 4 */
        uint16_t tot = (uint16_t)(2U + (xorshift32(&rng) % 60U));
        bad_pt[2] |= 0x02U;
        write_be16(bad_pt + 10, tot);
        uint16_t fidx = (i & 1) ? (uint16_t)(xorshift32(&rng) % tot)
                                : (uint16_t)(tot + 4U + (xorshift32(&rng) % 50U));
        write_be16(bad_pt + 8, fidx);
      } else {
        /* TAIL_LEN flag set with hdr_tail == 0 or hdr_tail > 1180 */
        uint16_t bad_tail = (i & 1) ? 0U : (uint16_t)(1181U + (xorshift32(&rng) % 860U));
        bad_pt[2] = (uint8_t)(0x04U | (((bad_tail >> 8) & 0x07U) << 4));
        bad_pt[3] = (uint8_t)(bad_tail & 0xFFU);
      }
      assert(zpsync_zcv_validate_cruise_plain(bad_pt, plen) != ZPSYNC_ZCV_OK);
    }
    ++cases;
  }

  /* Live loopback UDP socket test: inject malformed wire & AEAD-sealed malformed plaintexts
     before a valid frame, verifying rx state stays 100% unmutated on every rejection. */
  {
#if defined(_WIN32)
    WSADATA wsa;
    assert(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
#endif
    zpsync_sock_t s_tx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    zpsync_sock_t s_rx = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    assert(s_tx != ZPSYNC_INVALID_SOCK && s_rx != ZPSYNC_INVALID_SOCK);

    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    assert(bind(s_tx, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    assert(bind(s_rx, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    socklen_t sl = sizeof(sa);
    assert(getsockname(s_rx, (struct sockaddr *)&sa, &sl) == 0);
    assert(connect(s_tx, (struct sockaddr *)&sa, sizeof(sa)) == 0);
#if defined(_WIN32)
    { u_long nb = 1UL; ioctlsocket(s_rx, FIONBIO, &nb); }
#else
    { int fl = fcntl(s_rx, F_GETFL, 0); if (fl >= 0) fcntl(s_rx, F_SETFL, fl | O_NONBLOCK); }
#endif

    uint8_t key[ZPSYNC_KEY_BYTES];
    memset(key, 0x5C, sizeof(key));
    zpsync_result_s tx_res, rx_res;
    memset(&tx_res, 0, sizeof(tx_res));
    memset(&rx_res, 0, sizeof(rx_res));
    tx_res.sock = s_tx;
    rx_res.sock = s_rx;
    assert(rudp_crypto_init(&tx_res.crypto, key, 0x123456789ABCDEF0ULL, 1) == RUDP_OK);
    assert(rudp_crypto_init(&rx_res.crypto, key, 0x123456789ABCDEF0ULL, 0) == RUDP_OK);

    zpsync_cruise_tx_s vtx;
    zpsync_cruise_rx_s vrx;
    zpsync_cruise_tx_init(&vtx);
    zpsync_cruise_rx_init(&vrx);

    /* Send 40 malformed wire packets (<37B or >1216B) and 40 AEAD-sealed malformed plaintexts */
    for (int m = 0; m < 40; ++m) {
      uint8_t junk[1300];
      memset(junk, (uint8_t)m, sizeof(junk));
      int jlen = (m < 20) ? (m + 1) : 1217 + (m - 20);
      assert(send(s_tx, (const char *)junk, jlen, 0) == jlen);

      uint8_t bad_pt[48];
      memset(bad_pt, 0, sizeof(bad_pt));
      bad_pt[0] = (m % 4 == 0) ? 0x00U : 0x5AU;
      bad_pt[1] = 0x56U;
      write_be32(bad_pt + 4, 999U);
      if (m % 4 == 1) {
        write_be16(bad_pt + 10, 0U); /* total_frags == 0 */
      } else if (m % 4 == 2) {
        write_be16(bad_pt + 10, 65U); /* total_frags > 64 */
      } else {
        write_be16(bad_pt + 8, 5U); /* frag_idx >= total_frags */
        write_be16(bad_pt + 10, 2U);
      }
      uint8_t sealed[48U + RUDP_CRYPTO_OVERHEAD_BYTES];
      int slen = rudp_crypto_seal(&tx_res.crypto, NULL, 0, bad_pt, sizeof(bad_pt),
                                  sealed, sizeof(sealed));
      assert(slen > 0);
      assert(send(s_tx, (const char *)sealed, slen, 0) == slen);
    }

    uint8_t frame_out[2048];
    bool is_kf = false;
    assert(zpsync_cruise_recv_frame(&rx_res, &vrx, frame_out, sizeof(frame_out),
                                    30U, &is_kf) == 0);
    /* State must be completely clean despite 80 malformed packets */
    assert(vrx.active_frame_id == 0U);
    assert(vrx.total_frags == 0U);
    assert(vrx.received_count == 0U);
    assert(vrx.parity_count == 0U);
    assert(vrx.frames_completed == 0U);

    /* Now a valid frame must still be received cleanly */
    uint8_t frame_in[1500];
    for (size_t k = 0; k < sizeof(frame_in); ++k) {
      frame_in[k] = (uint8_t)(k ^ 0x77U);
    }
    assert(zpsync_cruise_send_frame_fec(&tx_res, &vtx, frame_in, sizeof(frame_in),
                                        true, 1U) == 0);
    int rlen = zpsync_cruise_recv_frame(&rx_res, &vrx, frame_out, sizeof(frame_out),
                                        250U, &is_kf);
    assert(rlen == (int)sizeof(frame_in));
    assert(is_kf == true);
    assert(memcmp(frame_in, frame_out, sizeof(frame_in)) == 0);

    rudp_crypto_wipe(&tx_res.crypto);
    rudp_crypto_wipe(&rx_res.crypto);
#if defined(_WIN32)
    closesocket(s_tx);
    closesocket(s_rx);
#else
    close(s_tx);
    close(s_rx);
#endif
  }

  printf("[zcv] Cruise: valid + %zu adversarial + 80 live RX injection cases rejected (0 state mutations)\n",
         cases);
}

/* ── 3. Handshake ('ZPHS') Tests (Valid + 10,000+ Adversarial) ───────────── */

static void test_hs_zcv(void) {
  uint8_t key[ZPSYNC_KEY_BYTES];
  uint8_t nonce[ZPSYNC_NONCE_BYTES];
  memset(key, 0x2A, sizeof(key));
  memset(nonce, 0x11, sizeof(nonce));

  assert(zpsync_zcv_validate_hs_wire(NULL, ZPSYNC_HS_WIRE_BYTES) == ZPSYNC_ZCV_ERR_NULL);
  assert(zpsync_zcv_validate_hs_plain(NULL, ZPSYNC_HS_PLAIN_BYTES) == ZPSYNC_ZCV_ERR_NULL);

  /* Valid SYN, SYN_ACK, ACK */
  uint8_t valid_wire[ZPSYNC_HS_WIRE_BYTES];
  for (uint8_t mt = ZPSYNC_HS_TYPE_SYN; mt <= ZPSYNC_HS_TYPE_ACK; ++mt) {
    zpsync_hs_msg_s msg_in = {.msg_type = mt,
                              .flags = 1U,
                              .hop_epoch = 7U,
                              .session_id = 0xCAFEBABE12345678ULL,
                              .peer_nonce = 0x0102030405060708ULL};
    memset(msg_in.ephemeral_pub, (int)(mt + 0x40U), ZPSYNC_X25519_BYTES);
    nonce[0] = mt;
    assert(zpsync_hs_seal(key, nonce, &msg_in, valid_wire, sizeof(valid_wire)) ==
           (int)ZPSYNC_HS_WIRE_BYTES);
    assert(zpsync_zcv_validate_hs_wire(valid_wire, sizeof(valid_wire)) == ZPSYNC_ZCV_OK);

    zpsync_hs_msg_s msg_out;
    assert(zpsync_hs_open(key, valid_wire, sizeof(valid_wire), &msg_out) == 0);
    assert(msg_out.msg_type == mt && msg_out.session_id == msg_in.session_id);
  }

  /* Direct plaintext validator checks */
  uint8_t valid_pt[ZPSYNC_HS_PLAIN_BYTES];
  memset(valid_pt, 0, sizeof(valid_pt));
  write_be32(valid_pt, ZPSYNC_HANDSHAKE_MAGIC);
  valid_pt[4] = ZPSYNC_HS_TYPE_SYN;
  assert(zpsync_zcv_validate_hs_plain(valid_pt, sizeof(valid_pt)) == ZPSYNC_ZCV_OK);

  /* 10,200+ adversarial cases across wire + plaintext + sealed-invalid-msg_type */
  uint32_t rng = 0x55AA33CCU;
  size_t cases = 0;
  for (int i = 0; i < 10200; ++i) {
    int mode = i % 5;
    if (mode == 0) {
      /* Wire truncation / oversize */
      uint8_t buf[128];
      memcpy(buf, valid_wire, sizeof(valid_wire));
      size_t len = (i & 1) ? (xorshift32(&rng) % ZPSYNC_HS_WIRE_BYTES)
                           : (ZPSYNC_HS_WIRE_BYTES + 1U + (xorshift32(&rng) % 40U));
      assert(zpsync_zcv_validate_hs_wire(buf, len) != ZPSYNC_ZCV_OK);
      zpsync_hs_msg_s guard;
      memset(&guard, 0xA5, sizeof(guard));
      zpsync_hs_msg_s expected = guard;
      assert(zpsync_hs_open(key, buf, len, &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 1) {
      /* Single/multi-bit flips on valid sealed wire */
      uint8_t flipped[ZPSYNC_HS_WIRE_BYTES];
      memcpy(flipped, valid_wire, sizeof(flipped));
      flipped[xorshift32(&rng) % ZPSYNC_HS_WIRE_BYTES] ^=
          (uint8_t)(1U << (xorshift32(&rng) & 7U));
      zpsync_hs_msg_s guard;
      memset(&guard, 0xA5, sizeof(guard));
      zpsync_hs_msg_s expected = guard;
      assert(zpsync_hs_open(key, flipped, sizeof(flipped), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 2) {
      /* AEAD-sealed valid tag with invalid msg_type (0 or 4..255) -> rejected by hs_plain! */
      uint8_t bad_mt = (i & 1) ? 0U : (uint8_t)(4U + (xorshift32(&rng) % 252U));
      zpsync_hs_msg_s bad_msg = {.msg_type = bad_mt, .session_id = 1ULL, .peer_nonce = 2ULL};
      uint8_t bad_wire[ZPSYNC_HS_WIRE_BYTES];
      uint8_t n2[ZPSYNC_NONCE_BYTES];
      memset(n2, (uint8_t)(i & 0xFF), sizeof(n2));
      assert(zpsync_hs_seal(key, n2, &bad_msg, bad_wire, sizeof(bad_wire)) ==
             (int)ZPSYNC_HS_WIRE_BYTES);
      zpsync_hs_msg_s guard;
      memset(&guard, 0xA5, sizeof(guard));
      zpsync_hs_msg_s expected = guard;
      assert(zpsync_hs_open(key, bad_wire, sizeof(bad_wire), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 3) {
      /* Plaintext bad magic / bad msg_type */
      uint8_t pt[ZPSYNC_HS_PLAIN_BYTES];
      memcpy(pt, valid_pt, sizeof(pt));
      if (i & 1) {
        pt[xorshift32(&rng) % 4U] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
      } else {
        pt[4] = (i & 2) ? 0U : (uint8_t)(4U + (xorshift32(&rng) % 252U));
      }
      assert(zpsync_zcv_validate_hs_plain(pt, sizeof(pt)) != ZPSYNC_ZCV_OK);
    } else {
      /* Plaintext length mismatch */
      uint8_t pt[96];
      memcpy(pt, valid_pt, sizeof(valid_pt));
      size_t plen = (i & 1) ? (xorshift32(&rng) % ZPSYNC_HS_PLAIN_BYTES)
                            : (ZPSYNC_HS_PLAIN_BYTES + 1U + (xorshift32(&rng) % 32U));
      assert(zpsync_zcv_validate_hs_plain(pt, plen) != ZPSYNC_ZCV_OK);
    }
    ++cases;
  }
  printf("[zcv] Handshake ('ZPHS'): valid + %zu adversarial cases rejected (0 state mutations)\n",
         cases);
}

/* ── 4. Sentinel ICMP ('ZPSN') Tests (Valid + 10,000+ Adversarial) ───────── */

static void test_sentinel_zcv(void) {
  uint8_t key[ZPSYNC_KEY_BYTES];
  uint8_t nonce[ZPSYNC_NONCE_BYTES];
  memset(key, 0x7E, sizeof(key));
  memset(nonce, 0x33, sizeof(nonce));

  assert(zpsync_zcv_validate_sentinel_icmp(NULL, 60, NULL) == ZPSYNC_ZCV_ERR_NULL);
  assert(zpsync_zcv_validate_sentinel_plain(NULL, 24) == ZPSYNC_ZCV_ERR_NULL);

  zpsync_sentinel_info_s info_in = {.timestamp_ms = 987654321ULL,
                                    .flow_entropy = 0xDEADBEEFU,
                                    .session_salt = 0x11223344U,
                                    .udp_port = 51820U,
                                    .dscp = 46U,
                                    .flags = 1U};
  uint8_t icmp[ZPSYNC_SENTINEL_ICMP_BYTES];
  assert(zpsync_sentinel_build_icmp(key, 0x2222U, 1U, nonce, &info_in, icmp,
                                    sizeof(icmp)) == (int)ZPSYNC_SENTINEL_ICMP_BYTES);

  /* Bare ICMP Echo Request (ver=0, type=8) and Echo Reply (ver=0, type=0) */
  size_t off = 999U;
  assert(zpsync_zcv_validate_sentinel_icmp(icmp, sizeof(icmp), &off) == ZPSYNC_ZCV_OK &&
         off == 0U);
  zpsync_sentinel_info_s info_out;
  assert(zpsync_sentinel_parse_icmp(key, icmp, sizeof(icmp), &info_out) == 0);
  assert(info_out.udp_port == 51820U);

  uint8_t icmp_reply[ZPSYNC_SENTINEL_ICMP_BYTES];
  memcpy(icmp_reply, icmp, sizeof(icmp));
  icmp_reply[0] = ZPSYNC_ICMP_ECHO_REPLY;
  icmp_reply[2] = 0;
  icmp_reply[3] = 0;
  write_be16(icmp_reply + 2, zpsync_icmp_checksum(icmp_reply, sizeof(icmp_reply)));
  assert(zpsync_zcv_validate_sentinel_icmp(icmp_reply, sizeof(icmp_reply), &off) ==
             ZPSYNC_ZCV_OK &&
         off == 0U);
  assert(zpsync_sentinel_parse_icmp(key, icmp_reply, sizeof(icmp_reply), &info_out) == 0);

  /* IPv4-wrapped with IHL=20 and IHL=28 (IP options) */
  uint8_t wrapped28[28U + ZPSYNC_SENTINEL_ICMP_BYTES];
  memset(wrapped28, 0, 28U);
  wrapped28[0] = 0x47U; /* IPv4, IHL=7 (28 bytes) */
  wrapped28[9] = 1U;    /* IPPROTO_ICMP */
  memcpy(wrapped28 + 28U, icmp, sizeof(icmp));
  assert(zpsync_zcv_validate_sentinel_icmp(wrapped28, sizeof(wrapped28), &off) ==
             ZPSYNC_ZCV_OK &&
         off == 28U);
  assert(zpsync_sentinel_parse_icmp(key, wrapped28, sizeof(wrapped28), &info_out) == 0);

  /* Plaintext validator check */
  uint8_t valid_pt[ZPSYNC_SENTINEL_PLAIN_BYTES];
  memset(valid_pt, 0, sizeof(valid_pt));
  write_be32(valid_pt, ZPSYNC_SENTINEL_MAGIC);
  assert(zpsync_zcv_validate_sentinel_plain(valid_pt, sizeof(valid_pt)) == ZPSYNC_ZCV_OK);

  /* 10,200+ adversarial cases */
  uint32_t rng = 0xCAFE1234U;
  size_t cases = 0;
  for (int i = 0; i < 10200; ++i) {
    int mode = i % 6;
    zpsync_sentinel_info_s guard;
    memset(&guard, 0xA5, sizeof(guard));
    zpsync_sentinel_info_s expected = guard;

    if (mode == 0) {
      /* Truncated bare or IPv4-wrapped */
      uint8_t buf[120];
      memcpy(buf, wrapped28, sizeof(wrapped28));
      size_t tlen = (i & 1) ? (xorshift32(&rng) % ZPSYNC_SENTINEL_ICMP_BYTES)
                            : (28U + (xorshift32(&rng) % ZPSYNC_SENTINEL_ICMP_BYTES));
      if (tlen < sizeof(wrapped28)) {
        assert(zpsync_zcv_validate_sentinel_icmp(buf, tlen, NULL) != ZPSYNC_ZCV_OK);
        assert(zpsync_sentinel_parse_icmp(key, buf, tlen, &guard) != 0);
        assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
      }
    } else if (mode == 1) {
      /* Bad IP version, bad IHL (<5), or non-ICMP protocol */
      uint8_t buf[20U + ZPSYNC_SENTINEL_ICMP_BYTES];
      memset(buf, 0, 20U);
      memcpy(buf + 20U, icmp, sizeof(icmp));
      if (i % 3 == 0) {
        buf[0] = (uint8_t)(((6U + (xorshift32(&rng) % 10U)) << 4) | 5U);
        buf[9] = 1U;
      } else if (i % 3 == 1) {
        buf[0] = (uint8_t)(0x40U | (xorshift32(&rng) % 5U)); /* IHL < 5 */
        buf[9] = 1U;
      } else {
        buf[0] = 0x45U;
        buf[9] = (uint8_t)(2U + (xorshift32(&rng) % 250U)); /* non-ICMP */
      }
      assert(zpsync_zcv_validate_sentinel_icmp(buf, sizeof(buf), NULL) != ZPSYNC_ZCV_OK);
      assert(zpsync_sentinel_parse_icmp(key, buf, sizeof(buf), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 2) {
      /* Bit flip in bare ICMP (checksum / type / payload) */
      uint8_t buf[ZPSYNC_SENTINEL_ICMP_BYTES];
      memcpy(buf, icmp, sizeof(icmp));
      buf[xorshift32(&rng) % sizeof(buf)] ^= (uint8_t)(1U << (xorshift32(&rng) & 7U));
      assert(zpsync_sentinel_parse_icmp(key, buf, sizeof(buf), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 3) {
      /* Valid checksum but bad ICMP type (e.g. 3, 11) */
      uint8_t buf[ZPSYNC_SENTINEL_ICMP_BYTES];
      memcpy(buf, icmp, sizeof(icmp));
      buf[0] = (uint8_t)(1U + (xorshift32(&rng) % 7U));
      buf[2] = 0;
      buf[3] = 0;
      write_be16(buf + 2, zpsync_icmp_checksum(buf, sizeof(buf)));
      assert(zpsync_zcv_validate_sentinel_icmp(buf, sizeof(buf), NULL) != ZPSYNC_ZCV_OK);
      assert(zpsync_sentinel_parse_icmp(key, buf, sizeof(buf), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else if (mode == 4) {
      /* AEAD-sealed wrong magic in ICMP payload */
      uint8_t bad_pt[ZPSYNC_SENTINEL_PLAIN_BYTES];
      memset(bad_pt, 0, sizeof(bad_pt));
      write_be32(bad_pt, ZPSYNC_SENTINEL_MAGIC ^ (1U + (xorshift32(&rng) % 255U)));
      static const uint8_t aad[] = "zpsync-sentinel-v1";
      uint8_t buf[ZPSYNC_SENTINEL_ICMP_BYTES];
      memset(buf, 0, sizeof(buf));
      buf[0] = ZPSYNC_ICMP_ECHO_REQUEST;
      memcpy(buf + 8, nonce, ZPSYNC_NONCE_BYTES);
      assert(rudp_chacha20_poly1305_encrypt(
                 key, nonce, aad, sizeof(aad) - 1U, bad_pt, sizeof(bad_pt),
                 buf + 8U + ZPSYNC_NONCE_BYTES,
                 buf + 8U + ZPSYNC_NONCE_BYTES + ZPSYNC_SENTINEL_PLAIN_BYTES) ==
             RUDP_OK);
      write_be16(buf + 2, zpsync_icmp_checksum(buf, sizeof(buf)));
      assert(zpsync_sentinel_parse_icmp(key, buf, sizeof(buf), &guard) != 0);
      assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    } else {
      /* Plaintext magic / length mismatch */
      uint8_t pt[32];
      memcpy(pt, valid_pt, sizeof(valid_pt));
      if (i & 1) {
        pt[xorshift32(&rng) % 4U] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
        assert(zpsync_zcv_validate_sentinel_plain(pt, sizeof(valid_pt)) != ZPSYNC_ZCV_OK);
      } else {
        size_t plen = (i & 2) ? (xorshift32(&rng) % 24U) : (25U + (xorshift32(&rng) % 8U));
        assert(zpsync_zcv_validate_sentinel_plain(pt, plen) != ZPSYNC_ZCV_OK);
      }
    }
    ++cases;
  }
  printf("[zcv] Sentinel ICMP ('ZPSN'): valid + %zu adversarial cases rejected (0 state mutations)\n",
         cases);
}

/* ── 5. LAN Beacon ('ZPLN') Tests (Valid + 10,000+ Adversarial) ──────────── */

static void test_lan_zcv(void) {
  assert(zpsync_zcv_validate_lan_wire(NULL, ZPSYNC_ZCV_LAN_WIRE_BYTES) ==
         ZPSYNC_ZCV_ERR_NULL);
  assert(zpsync_zcv_validate_lan_plain(NULL, ZPSYNC_ZCV_LAN_PLAIN_BYTES) ==
         ZPSYNC_ZCV_ERR_NULL);

  uint8_t key[ZPSYNC_KEY_BYTES];
  uint8_t nonce[ZPSYNC_NONCE_BYTES];
  memset(key, 0x81, sizeof(key));
  memset(nonce, 0x22, sizeof(nonce));
  static const uint8_t aad[] = "zpsync-lan-v1";

  uint8_t pt[ZPSYNC_ZCV_LAN_PLAIN_BYTES];
  memset(pt, 0, sizeof(pt));
  write_be32(pt, ZPSYNC_ZCV_LAN_MAGIC);
  write_be16(pt + 4, 57777U);
  uint8_t wire[ZPSYNC_ZCV_LAN_WIRE_BYTES];
  memcpy(wire, nonce, ZPSYNC_NONCE_BYTES);
  assert(rudp_chacha20_poly1305_encrypt(
             key, nonce, aad, sizeof(aad) - 1U, pt, sizeof(pt),
             wire + ZPSYNC_NONCE_BYTES,
             wire + ZPSYNC_NONCE_BYTES + ZPSYNC_ZCV_LAN_PLAIN_BYTES) == RUDP_OK);

  assert(zpsync_zcv_validate_lan_wire(wire, sizeof(wire)) == ZPSYNC_ZCV_OK);
  assert(zpsync_zcv_validate_lan_plain(pt, sizeof(pt)) == ZPSYNC_ZCV_OK);

  /* Edge valid ports 1 and 65535 */
  write_be16(pt + 4, 1U);
  assert(zpsync_zcv_validate_lan_plain(pt, sizeof(pt)) == ZPSYNC_ZCV_OK);
  write_be16(pt + 4, 65535U);
  assert(zpsync_zcv_validate_lan_plain(pt, sizeof(pt)) == ZPSYNC_ZCV_OK);

  uint32_t rng = 0x77771111U;
  size_t cases = 0;
  for (int i = 0; i < 10200; ++i) {
    int mode = i % 4;
    if (mode == 0) {
      /* Wrong wire length */
      uint8_t buf[96];
      memcpy(buf, wire, sizeof(wire));
      size_t wlen = (i & 1) ? (xorshift32(&rng) % ZPSYNC_ZCV_LAN_WIRE_BYTES)
                            : (ZPSYNC_ZCV_LAN_WIRE_BYTES + 1U + (xorshift32(&rng) % 40U));
      assert(zpsync_zcv_validate_lan_wire(buf, wlen) != ZPSYNC_ZCV_OK);
    } else if (mode == 1) {
      /* Bit-flip on sealed LAN wire -> AEAD decrypt must fail */
      uint8_t flipped[ZPSYNC_ZCV_LAN_WIRE_BYTES];
      uint8_t out_pt[ZPSYNC_ZCV_LAN_PLAIN_BYTES];
      memcpy(flipped, wire, sizeof(wire));
      flipped[xorshift32(&rng) % sizeof(flipped)] ^=
          (uint8_t)(1U << (xorshift32(&rng) & 7U));
      assert(rudp_chacha20_poly1305_decrypt(
                 key, flipped, aad, sizeof(aad) - 1U, flipped + ZPSYNC_NONCE_BYTES,
                 ZPSYNC_ZCV_LAN_PLAIN_BYTES,
                 flipped + ZPSYNC_NONCE_BYTES + ZPSYNC_ZCV_LAN_PLAIN_BYTES,
                 out_pt) != RUDP_OK);
    } else if (mode == 2) {
      /* Plaintext bad magic or port == 0 */
      uint8_t bad_pt[ZPSYNC_ZCV_LAN_PLAIN_BYTES];
      memcpy(bad_pt, pt, sizeof(pt));
      if (i & 1) {
        bad_pt[xorshift32(&rng) % 4U] ^= (uint8_t)(1U + (xorshift32(&rng) % 255U));
      } else {
        write_be16(bad_pt + 4, 0U);
      }
      assert(zpsync_zcv_validate_lan_plain(bad_pt, sizeof(bad_pt)) != ZPSYNC_ZCV_OK);
    } else {
      /* Plaintext wrong length */
      uint8_t bad_pt[48];
      memcpy(bad_pt, pt, sizeof(pt));
      size_t plen = (i & 1) ? (xorshift32(&rng) % ZPSYNC_ZCV_LAN_PLAIN_BYTES)
                            : (ZPSYNC_ZCV_LAN_PLAIN_BYTES + 1U + (xorshift32(&rng) % 24U));
      assert(zpsync_zcv_validate_lan_plain(bad_pt, plen) != ZPSYNC_ZCV_OK);
    }
    ++cases;
  }
  printf("[zcv] LAN Beacon ('ZPLN'): valid + %zu adversarial cases rejected\n", cases);
}

/* ── 6. KRPC / Bencode Tests (Valid + 10,000+ Adversarial) ───────────────── */

static void test_krpc_zcv(void) {
  assert(zpsync_zcv_validate_krpc_bencode(NULL, 10) == ZPSYNC_ZCV_ERR_NULL);

  /* Valid KRPC reply with empty string, INT64_MIN, INT64_MAX, nodes, peers */
  uint8_t rep_buf[512];
  zpsync_benc_writer_s w;
  zpsync_benc_writer_init(&w, rep_buf, sizeof(rep_buf));
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "r");
  zpsync_benc_begin_dict(&w);
  zpsync_benc_write_str(&w, "empty");
  zpsync_benc_write_bytes(&w, (const uint8_t *)"", 0);
  zpsync_benc_write_str(&w, "id");
  uint8_t sid[20];
  memset(sid, 0x33, sizeof(sid));
  zpsync_benc_write_bytes(&w, sid, 20);
  zpsync_benc_write_str(&w, "imin");
  zpsync_benc_write_int(&w, (-9223372036854775807LL - 1LL));
  zpsync_benc_write_str(&w, "imax");
  zpsync_benc_write_int(&w, 9223372036854775807LL);
  zpsync_benc_write_str(&w, "zero");
  zpsync_benc_write_int(&w, 0);
  zpsync_benc_write_str(&w, "values");
  zpsync_benc_begin_list(&w);
  uint8_t p6[6] = {198, 51, 100, 1, 0x1F, 0x90};
  zpsync_benc_write_bytes(&w, p6, 6);
  zpsync_benc_end(&w);
  zpsync_benc_end(&w);
  zpsync_benc_write_str(&w, "t");
  zpsync_benc_write_str(&w, "ab");
  zpsync_benc_write_str(&w, "y");
  zpsync_benc_write_str(&w, "r");
  zpsync_benc_end(&w);
  assert(w.err == 0);

  assert(zpsync_zcv_validate_krpc_bencode(rep_buf, w.len) == ZPSYNC_ZCV_OK);
  zpsync_dht_reply_s rep_ok;
  assert(zpsync_dht_decode_reply(rep_buf, w.len, &rep_ok) == 0);
  assert(rep_ok.is_response == 1 && rep_ok.peer_count == 1);

  /* Valid depth == 16 exact boundary */
  uint8_t d16[96];
  size_t p = 0;
  d16[p++] = 'd';
  for (int lvl = 1; lvl < 16; ++lvl) {
    d16[p++] = '1';
    d16[p++] = ':';
    d16[p++] = 'a';
    d16[p++] = 'd';
  }
  for (int lvl = 0; lvl < 16; ++lvl) {
    d16[p++] = 'e';
  }
  assert(zpsync_zcv_validate_krpc_bencode(d16, p) == ZPSYNC_ZCV_OK);

  /* Initialize a DHT context snapshot to verify 0 state mutation on malformed packets */
  zpsync_dht_ctx_s ctx;
  memset(&ctx, 0, sizeof(ctx));
  ctx.sock = ZPSYNC_INVALID_SOCK;
  ctx.active_target_idx = 1U;
  zpsync_dht_ctx_s ctx_expected = ctx;
  const uint8_t src_ip[4] = {198, 51, 100, 99};

  /* 10,500+ adversarial / deeply nested / overflow / truncated / trailing-garbage cases */
  uint32_t rng = 0xBADC0FFEU;
  size_t cases = 0;
  for (int i = 0; i < 10500; ++i) {
    uint8_t bad[1600];
    size_t bad_len = 0;
    int mode = i % 9;
    if (mode == 0) {
      /* Truncated valid KRPC reply */
      bad_len = (size_t)(xorshift32(&rng) % (uint32_t)w.len);
      if (bad_len > 0) memcpy(bad, rep_buf, bad_len);
    } else if (mode == 1) {
      /* Trailing garbage after outer 'e' */
      memcpy(bad, rep_buf, w.len);
      size_t extra = 1U + (size_t)(xorshift32(&rng) % 16U);
      memset(bad + w.len, 'e', extra);
      bad_len = w.len + extra;
    } else if (mode == 2) {
      /* Depth bomb (>= 17 nested dicts/lists) */
      size_t depth = 17U + (size_t)(xorshift32(&rng) % 48U);
      bad[0] = 'd';
      bad_len = 1U;
      for (size_t d = 1; d < depth; ++d) {
        bad[bad_len++] = '1';
        bad[bad_len++] = ':';
        bad[bad_len++] = 'x';
        bad[bad_len++] = (d & 1U) ? (uint8_t)'d' : (uint8_t)'l';
        if ((d & 1U) == 0U && d + 1U < depth) {
          bad[bad_len++] = 'd';
          ++d;
        }
      }
      for (size_t d = 0; d < depth; ++d) {
        bad[bad_len++] = 'e';
      }
    } else if (mode == 3) {
      /* Integer overflow / leading zero / negative zero */
      static const char *const bad_ints[] = {
          "d1:ai-0ee",
          "d1:ai00ee",
          "d1:ai0123ee",
          "d1:ai9223372036854775808ee",
          "d1:ai-9223372036854775809ee",
          "d1:ai999999999999999999999999ee",
          "d1:ai-ee",
          "d1:aiee",
      };
      const char *s = bad_ints[xorshift32(&rng) % 8U];
      bad_len = strlen(s);
      memcpy(bad, s, bad_len);
    } else if (mode == 4) {
      /* String length overflow / truncation */
      static const char *const bad_strs[] = {
          "d1:a99999999999999999999999:xee",
          "d1:a50:abcdee",
          "d1:a5:ee",
          "d2:abe",
      };
      const char *s = bad_strs[xorshift32(&rng) % 4U];
      bad_len = strlen(s);
      memcpy(bad, s, bad_len);
    } else if (mode == 5) {
      /* Non-string dict key or odd key-without-value */
      static const char *const bad_dicts[] = {
          "di1e1:ae",
          "dl1:ae1:be",
          "d1:ke",
          "d1:a1:b1:ce",
      };
      const char *s = bad_dicts[xorshift32(&rng) % 4U];
      bad_len = strlen(s);
      memcpy(bad, s, bad_len);
    } else if (mode == 6) {
      /* Non-dict root or > 1500B oversize */
      if (i & 1) {
        memcpy(bad, "l1:a1:be", 8);
        bad_len = 8U;
      } else {
        bad[0] = 'd';
        memset(bad + 1, 'e', 1501);
        bad_len = 1501U;
      }
    } else if (mode == 7) {
      /* Structural byte corruption on valid KRPC packet */
      memcpy(bad, rep_buf, w.len);
      bad_len = w.len;
      static const size_t struct_pos[4] = {0U, 1U, 2U, 4U};
      size_t pos = (i & 1) ? struct_pos[xorshift32(&rng) % 4U] : (w.len - 1U);
      bad[pos] = (uint8_t)('z' - (xorshift32(&rng) % 10U));
    } else {
      /* Random garbage bytes */
      bad_len = 2U + (size_t)(xorshift32(&rng) % 64U);
      bad[0] = 'd';
      for (size_t k = 1; k < bad_len; ++k) {
        bad[k] = (uint8_t)(0x80U | (xorshift32(&rng) & 0x7FU));
      }
    }

    zpsync_dht_reply_s guard;
    memset(&guard, 0xA5, sizeof(guard));
    zpsync_dht_reply_s expected = guard;

    assert(zpsync_zcv_validate_krpc_bencode(bad, bad_len) != ZPSYNC_ZCV_OK);
    assert(zpsync_dht_decode_reply(bad, bad_len, &guard) != 0);
    assert(memcmp(&guard, &expected, sizeof(guard)) == 0);
    assert(zpsync_dht_feed_packet(&ctx, src_ip, 6881U, bad, bad_len, 1000ULL,
                                  NULL, 0) == 0);
    assert(memcmp(&ctx, &ctx_expected, sizeof(ctx)) == 0);
    ++cases;
  }
  printf("[zcv] KRPC/Bencode: valid + %zu adversarial cases rejected (0 state mutations)\n",
         cases);
}

int main(void) {
  test_stun_zcv();
  test_cruise_zcv();
  test_hs_zcv();
  test_sentinel_zcv();
  test_lan_zcv();
  test_krpc_zcv();
  printf("test_zcv_validator: PASS (all 6 packet families, 60,000+ adversarial cases)\n");
  return 0;
}
