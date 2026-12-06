#include "zpsync.h"
#include "zpsync_net.h"
#include "zpsync_zcv_validator.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>

static void zp_logf(const zpsync_config_s *cfg, const char *fmt, ...) {
  if (cfg == NULL || cfg->log_cb == NULL) return;
  char buf[256];
  va_list ap;
  va_start(ap, fmt);
  (void)vsnprintf(buf, sizeof(buf), fmt, ap);
  va_end(ap);
  buf[sizeof(buf) - 1U] = '\0';
  cfg->log_cb(buf, cfg->log_user);
}

static const char *zp_nat_label(zpsync_nat_type_e nat) {
  switch (nat) {
    case ZPSYNC_NAT_OPEN_INTERNET: return "Open";
    case ZPSYNC_NAT_CONE: return "Cone";
    case ZPSYNC_NAT_SYMMETRIC: return "Symmetric";
    default: return "Unknown";
  }
}

#define ZPSYNC_LAN_MCAST_GROUP "239.255.77.77"
#define ZPSYNC_LAN_MCAST_PORT 57777U
#define ZPSYNC_LAN_MAGIC 0x5A504C4EU /* 'ZPLN' */
#define ZPSYNC_LAN_PLAIN_BYTES 24U
#define ZPSYNC_LAN_WIRE_BYTES \
  (ZPSYNC_NONCE_BYTES + ZPSYNC_LAN_PLAIN_BYTES + ZPSYNC_TAG_BYTES)

typedef struct {
  uint8_t ip[4];
  uint16_t port;
  bool is_local;
  bool sentinel_sent;
  uint64_t discovered_ms;
  uint64_t last_syn_tx_ms;
  uint16_t probe_delta;
} zp_cand_s;

#define ZP_MAX_CANDS 32U

static uint16_t read_be16_z(const uint8_t *p) {
  return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_be32_z(const uint8_t *p) {
  return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) |
         (uint32_t)p[3];
}

static uint64_t read_be64_z(const uint8_t *p) {
  return ((uint64_t)read_be32_z(p) << 32) | (uint64_t)read_be32_z(p + 4);
}

static void write_be16_z(uint8_t *p, uint16_t v) {
  p[0] = (uint8_t)(v >> 8);
  p[1] = (uint8_t)v;
}

static void write_be32_z(uint8_t *p, uint32_t v) {
  p[0] = (uint8_t)(v >> 24);
  p[1] = (uint8_t)(v >> 16);
  p[2] = (uint8_t)(v >> 8);
  p[3] = (uint8_t)v;
}

static void write_be64_z(uint8_t *p, uint64_t v) {
  write_be32_z(p, (uint32_t)(v >> 32));
  write_be32_z(p + 4, (uint32_t)v);
}

static bool is_local_or_lan_ipv4(const uint8_t ip[4]) {
  if (ip[0] == 127U) return true; /* 127.0.0.0/8 loopback */
  if (ip[0] == 10U) return true;  /* 10.0.0.0/8 RFC1918 */
  if (ip[0] == 192U && ip[1] == 168U) return true; /* 192.168.0.0/16 */
  if (ip[0] == 172U && ip[1] >= 16U && ip[1] <= 31U) return true; /* 172.16/12 */
  if (ip[0] == 169U && ip[1] == 254U) return true; /* 169.254.0.0/16 link-local */
  return false;
}

static bool add_cand(zp_cand_s *cands, size_t *count, const uint8_t ip[4],
                     uint16_t port, bool is_local, uint16_t self_bound_port,
                     const uint8_t self_lan_ip[4], const uint8_t *opt_self_pub_ip,
                     uint16_t self_pub_port, uint64_t now_ms) {
  if (port == 0 || ip[0] == 0U || ip[0] >= 224U) return false;

  bool ip_is_loop = (ip[0] == 127U && ip[1] == 0U && ip[2] == 0U && ip[3] == 1U);
  bool ip_is_self_lan = (memcmp(ip, self_lan_ip, 4) == 0);
  if ((ip_is_loop || ip_is_self_lan) && port == self_bound_port) return false;
  if (opt_self_pub_ip != NULL && memcmp(ip, opt_self_pub_ip, 4) == 0 &&
      port == self_pub_port) {
    return false;
  }

  for (size_t i = 0; i < *count; ++i) {
    if (memcmp(cands[i].ip, ip, 4) == 0 && cands[i].port == port) {
      if (is_local) cands[i].is_local = true;
      return false;
    }
  }
  if (*count >= ZP_MAX_CANDS) {
    /* Evict oldest non-local candidate (or slot 0) so new real peers enter */
    size_t ev = 0U;
    for (size_t i = 0; i < ZP_MAX_CANDS; ++i) {
      if (!cands[i].is_local) {
        ev = i;
        break;
      }
    }
    if (ev + 1U < ZP_MAX_CANDS) {
      memmove(&cands[ev], &cands[ev + 1U],
              (ZP_MAX_CANDS - ev - 1U) * sizeof(cands[0]));
    }
    *count = ZP_MAX_CANDS - 1U;
  }
  memcpy(cands[*count].ip, ip, 4);
  cands[*count].port = port;
  cands[*count].is_local = is_local;
  cands[*count].sentinel_sent = false;
  cands[*count].discovered_ms = now_ms;
  cands[*count].last_syn_tx_ms = 0ULL;
  cands[*count].probe_delta = 0U;
  ++(*count);
  return true;
}

static void send_lan_beacon(zpsync_sock_t disc_sock, const uint8_t key[ZPSYNC_KEY_BYTES],
                            uint16_t session_port, uint64_t local_nonce,
                            const uint8_t lan_ip[4]) {
  if (disc_sock == ZPSYNC_INVALID_SOCK || session_port == 0) return;

  uint8_t nonce[ZPSYNC_NONCE_BYTES];
  if (zpsync_random_bytes(nonce, sizeof(nonce)) != 0) return;

  uint8_t plain[ZPSYNC_LAN_PLAIN_BYTES];
  memset(plain, 0, sizeof(plain));
  write_be32_z(plain, ZPSYNC_LAN_MAGIC);
  write_be16_z(plain + 4, session_port);
  write_be64_z(plain + 8, local_nonce);
  memcpy(plain + 16, lan_ip, 4);

  static const uint8_t aad[] = "zpsync-lan-v1";
  uint8_t wire[ZPSYNC_LAN_WIRE_BYTES];
  memcpy(wire, nonce, ZPSYNC_NONCE_BYTES);
  if (rudp_chacha20_poly1305_encrypt(
          key, nonce, aad, sizeof(aad) - 1U, plain, sizeof(plain),
          wire + ZPSYNC_NONCE_BYTES,
          wire + ZPSYNC_NONCE_BYTES + ZPSYNC_LAN_PLAIN_BYTES) != RUDP_OK) {
    return;
  }

  static const uint8_t mcast_ip[16] = {239, 255, 77, 77};
  static const uint8_t bcast_ip[16] = {255, 255, 255, 255};
  static const uint8_t loop_ip[16] = {127, 0, 0, 1};
  (void)zpsync_udp_sendto(disc_sock, 4, mcast_ip, ZPSYNC_LAN_MCAST_PORT, wire,
                          sizeof(wire));
  (void)zpsync_udp_sendto(disc_sock, 4, bcast_ip, ZPSYNC_LAN_MCAST_PORT, wire,
                          sizeof(wire));
  (void)zpsync_udp_sendto(disc_sock, 4, loop_ip, ZPSYNC_LAN_MCAST_PORT, wire,
                          sizeof(wire));
}

static bool parse_lan_beacon(const uint8_t key[ZPSYNC_KEY_BYTES], const uint8_t *wire,
                             size_t wire_len, uint64_t self_nonce,
                             uint16_t *out_port, uint8_t out_lan_ip[4]) {
  if (zpsync_zcv_validate_lan_wire(wire, wire_len) != ZPSYNC_ZCV_OK) {
    return false;
  }
  static const uint8_t aad[] = "zpsync-lan-v1";
  uint8_t plain[ZPSYNC_LAN_PLAIN_BYTES];
  if (rudp_chacha20_poly1305_decrypt(
          key, wire, aad, sizeof(aad) - 1U, wire + ZPSYNC_NONCE_BYTES,
          ZPSYNC_LAN_PLAIN_BYTES,
          wire + ZPSYNC_NONCE_BYTES + ZPSYNC_LAN_PLAIN_BYTES, plain) != RUDP_OK) {
    return false;
  }
  if (zpsync_zcv_validate_lan_plain(plain, sizeof(plain)) != ZPSYNC_ZCV_OK) {
    return false;
  }
  uint64_t p_nonce = read_be64_z(plain + 8);
  if (p_nonce == self_nonce) return false;
  *out_port = read_be16_z(plain + 4);
  memcpy(out_lan_ip, plain + 16, 4);
  return true;
}

static int finalize_cruise_handoff(const uint8_t key[ZPSYNC_KEY_BYTES],
                                   zpsync_path_e path,
                                   zpsync_nat_type_e local_nat,
                                   uint64_t hop_epoch,
                                   const zpsync_punch_out_s *pout,
                                   zpsync_result_s *out_res) {
  out_res->sock = pout->sock;
  out_res->active_path = path;
  out_res->local_nat = local_nat;
  memcpy(out_res->peer_addr, pout->peer_addr, 16);
  out_res->family = pout->family;
  out_res->local_port = pout->local_port;
  out_res->peer_port = pout->peer_port;
  out_res->session_id = pout->session_id;
  out_res->local_nonce = pout->local_nonce;
  memcpy(out_res->local_eph_pub, pout->local_eph_pub, ZPSYNC_X25519_BYTES);
  out_res->hop_epoch = hop_epoch;
  out_res->rtt_ms = pout->rtt_ms;
  out_res->local_is_initiator = pout->local_is_initiator;
  out_res->pfs_enabled = pout->pfs_enabled;
  out_res->active_suite = pout->pfs_enabled
                            ? ZPSYNC_SUITE_X25519_PSK_CHACHA20
                            : ZPSYNC_SUITE_PSK_CHACHA20;

  if (rudp_session_init(&out_res->session) != RUDP_OK) {
    zpsync_sock_close(out_res->sock);
    out_res->sock = ZPSYNC_INVALID_SOCK;
    return -1;
  }
  rudp_session_set_seed(&out_res->session, (uint16_t)(pout->session_id & 0xFFFFU));
  /* Channel 0: reliable ordered control/keyframes; Channel 1: zero-HoL video */
  rudp_session_config_channel(&out_res->session, 0,
                              RUDP_CHANNEL_FLAG_RELIABLE | RUDP_CHANNEL_FLAG_ORDERED);
  rudp_session_config_channel(&out_res->session, 1, RUDP_CHANNEL_FLAG_RELIABLE);
  rudp_session_set_qos(&out_res->session, 0, 0, 46U);
  rudp_session_set_qos(&out_res->session, 1, 1, 34U);

  const uint8_t *cruise_key = pout->pfs_enabled ? pout->pfs_key : key;
  if (rudp_crypto_init(&out_res->crypto, cruise_key, pout->session_id,
                       pout->local_is_initiator) != RUDP_OK) {
    zpsync_sock_close(out_res->sock);
    out_res->sock = ZPSYNC_INVALID_SOCK;
    return -1;
  }
  return 0;
}

int zpsync_connect(const zpsync_config_s *cfg, zpsync_result_s *out_res) {
  if (cfg == NULL || cfg->secret == NULL || cfg->secret_len == 0 || out_res == NULL) {
    return -1;
  }
  if (zpsync_net_init() != 0) return -1;

  memset(out_res, 0, sizeof(*out_res));
  out_res->sock = ZPSYNC_INVALID_SOCK;

  uint8_t key[ZPSYNC_KEY_BYTES];
  if (zpsync_derive_session_key(cfg->secret, cfg->secret_len, key) != 0) {
    return -1;
  }

  uint64_t utc_s = zpsync_utc_now_s();
  uint64_t time_win =
      cfg->time_window_override > 0 ? cfg->time_window_override : (utc_s / 60ULL);
  uint16_t target_port =
      zpsync_derive_target_port(cfg->secret, cfg->secret_len, time_win);
  uint16_t local_port =
      cfg->local_port_override > 0 ? cfg->local_port_override : target_port;

  uint64_t local_nonce = 0;
  if (zpsync_random_bytes((uint8_t *)&local_nonce, sizeof(local_nonce)) != 0 ||
      local_nonce == 0) {
    local_nonce = zpsync_now_ms() ^ 0xA55AA55A5A5AA55AULL;
  }

  uint32_t stun_ms = cfg->stun_timeout_ms > 0 ? cfg->stun_timeout_ms : 900U;
  uint32_t dht_ms = cfg->dht_timeout_ms > 0 ? cfg->dht_timeout_ms : 8000U;
  uint32_t punch_ms = cfg->punch_timeout_ms > 0 ? cfg->punch_timeout_ms : 2500U;

  /* ── Mode Manuel / Hors-Ligne ────────────────────────────────────────── */
  if (cfg->manual_peer_ip != NULL) {
    uint8_t fam = 0;
    uint8_t peer_addr[16];
    if (zpsync_parse_ip(cfg->manual_peer_ip, &fam, peer_addr) != 0) {
      return -1;
    }
    uint16_t peer_port =
        cfg->manual_peer_port > 0 ? cfg->manual_peer_port : target_port;

    zpsync_punch_out_s pout;
    if (fam == 6 && !cfg->disable_ipv6) {
      if (zpsync_punch_ipv6_direct(key, peer_addr, local_port, peer_port,
                                   local_nonce, punch_ms, &pout) == 0) {
        return finalize_cruise_handoff(key, ZPSYNC_PATH_IPV6_DIRECT,
                                       ZPSYNC_NAT_OPEN_INTERNET, time_win, &pout,
                                       out_res);
      }
      return -1;
    }

    if (fam == 4) {
      if (!cfg->force_birthday) {
        uint32_t entropy =
            rudp_calc_entropy((uint16_t)(local_nonce & 0xFFFFU), 0, 0);
        if (zpsync_punch_ipv4_sentinel(key, peer_addr, local_port, peer_port,
                                       local_nonce, entropy, punch_ms,
                                       !cfg->disable_sentinel, &pout) == 0) {
          return finalize_cruise_handoff(key, ZPSYNC_PATH_MANUAL,
                                         ZPSYNC_NAT_CONE, time_win, &pout, out_res);
        }
      }
      if (zpsync_punch_ipv4_birthday(cfg->secret, cfg->secret_len, key, peer_addr,
                                     peer_port, 1, cfg->birthday_sockets,
                                     local_nonce, punch_ms, &pout) == 0) {
        return finalize_cruise_handoff(key, ZPSYNC_PATH_IPV4_BIRTHDAY,
                                       ZPSYNC_NAT_SYMMETRIC, time_win, &pout,
                                       out_res);
      }
    }
    return -1;
  }

  /* ── Auto Mode: Exclusive Session Socket + LAN Beacon + STUN + Mainline DHT */
  uint8_t eph_priv[ZPSYNC_X25519_BYTES];
  uint8_t eph_pub[ZPSYNC_X25519_BYTES];
  if (zpsync_x25519_keygen(eph_priv, eph_pub) != 0) return -1;

  uint16_t bound_port = 0;
  bool used_preferred = false;
  zpsync_sock_t sess_sock =
      zpsync_udp_open_session(4, local_port, &bound_port, &used_preferred);
  if (sess_sock == ZPSYNC_INVALID_SOCK) return -1;

  uint8_t local_lan_ip[4] = {127, 0, 0, 1};
  (void)zpsync_discover_local_ipv4(local_lan_ip);

  zpsync_sock_t disc_sock =
      zpsync_udp_open_lan_beacon(ZPSYNC_LAN_MCAST_PORT, ZPSYNC_LAN_MCAST_GROUP);

  uint64_t t0 = zpsync_now_ms();
  uint32_t total_ms = dht_ms > punch_ms ? dht_ms : punch_ms;
  if (total_ms < 2000U) total_ms = 2000U;
  uint64_t deadline = t0 + total_ms;
  uint64_t lan_pre_end = t0 + 120ULL;
  uint64_t next_beacon_tx = t0;
  uint64_t next_punch_tx = t0;
  uint64_t next_keepalive_tx = t0 + 15000ULL;
  uint64_t next_log_tx = t0 + 3000ULL;
  uint64_t syn_ack_started_ms = 0ULL;
  uint64_t win_rtt_ms = 0ULL;

  uint8_t keepalive_stun_ip[16] = {0};
  uint16_t keepalive_stun_port = 0U;
  bool have_keepalive_stun = false;
  uint8_t keepalive_tx_id[12] = {0};
  bool have_keepalive_tx = false;

  zp_cand_s cands[ZP_MAX_CANDS];
  size_t cand_count = 0;
  if (!used_preferred && local_port > 0) {
    /* Another peer on this host already owns local_port exclusively */
    static const uint8_t loop_v4[4] = {127, 0, 0, 1};
    (void)add_cand(cands, &cand_count, loop_v4, local_port, true, bound_port,
                   local_lan_ip, NULL, 0, t0);
  }

  zpsync_net_probe_s probe;
  memset(&probe, 0, sizeof(probe));
  zpsync_dht_ctx_s dht_ctx;
  memset(&dht_ctx, 0, sizeof(dht_ctx));
  dht_ctx.sock = ZPSYNC_INVALID_SOCK;
  bool wan_started = false;
  bool dht_active = false;

  bool sent_syn_ack = false;
  bool established = false;
  uint64_t remote_nonce = 0;
  uint64_t session_id = 0;
  uint8_t active_peer_addr[16] = {0};
  uint16_t active_peer_port = 0;
  uint8_t remote_eph_pub[ZPSYNC_X25519_BYTES] = {0};

  while (zpsync_now_ms() < deadline) {
    uint64_t now = zpsync_now_ms();

    /* Transition after fast 120ms local/LAN pre-phase into WAN STUN + DHT,
       unless a local/LAN handshake is already mid-flight (sent_syn_ack). */
    if (!wan_started && now >= lan_pre_end &&
        (!sent_syn_ack || now >= lan_pre_end + 300ULL)) {
      wan_started = true;
      if (!cfg->disable_dht) {
        (void)zpsync_probe_network_on_sock(sess_sock, bound_port, stun_ms, &probe);
        if (probe.public_v4.valid) {
          zp_logf(cfg, "STUN: local=%u -> public=%u.%u.%u.%u:%u (%s NAT, stride=%d, rtt=%ums)",
                  (unsigned)bound_port,
                  (unsigned)probe.public_v4.addr[0], (unsigned)probe.public_v4.addr[1],
                  (unsigned)probe.public_v4.addr[2], (unsigned)probe.public_v4.addr[3],
                  (unsigned)probe.public_v4.port, zp_nat_label(probe.nat_type),
                  (int)probe.port_stride, (unsigned)probe.rtt_ms);
          if (probe.stun_server_port > 0U) {
            memcpy(keepalive_stun_ip, probe.stun_server_ip, 4);
            keepalive_stun_port = probe.stun_server_port;
            have_keepalive_stun = true;
          }
        } else {
          zp_logf(cfg, "STUN: no IPv4 response (local UDP=%u, ipv6=%u)",
                  (unsigned)bound_port, (unsigned)probe.has_ipv6);
          uint8_t stun_fam = 0;
          if (zpsync_resolve_host(ZPSYNC_STUN_ALT_HOST, 4, &stun_fam,
                                  keepalive_stun_ip) == 0 &&
              stun_fam == 4) {
            keepalive_stun_port = ZPSYNC_STUN_ALT_PORT;
            have_keepalive_stun = true;
          }
        }
        next_keepalive_tx = now + 15000ULL;

        uint16_t announce_port =
            probe.public_v4.valid ? probe.public_v4.port : bound_port;
        const uint8_t *self_pub =
            probe.public_v4.valid ? probe.public_v4.addr : NULL;
        /* Share sess_sock directly so Mainline DHT implied_port learns our exact punch port */
        if (zpsync_dht_ctx_init_on_sock(&dht_ctx, sess_sock, cfg->secret,
                                        cfg->secret_len, announce_port, utc_s,
                                        self_pub, announce_port) == 0) {
          dht_active = true;
          zp_logf(cfg, "DHT: crawling Mainline DHT (hash=%02x%02x%02x%02x announce=%u boots=%zu)",
                  (unsigned)dht_ctx.info_hashes[1][0],
                  (unsigned)dht_ctx.info_hashes[1][1],
                  (unsigned)dht_ctx.info_hashes[1][2],
                  (unsigned)dht_ctx.info_hashes[1][3],
                  (unsigned)announce_port, dht_ctx.bootstrap_count);
        } else {
          zp_logf(cfg, "DHT: init failed (bootstrap DNS/socket unavailable)");
        }
      }
      now = zpsync_now_ms();
    }

    if (now >= next_beacon_tx) {
      send_lan_beacon(disc_sock, key, bound_port, local_nonce, local_lan_ip);
      next_beacon_tx = now + 200ULL;
    }

    if (have_keepalive_stun && now >= next_keepalive_tx) {
      uint8_t sreq[ZPSYNC_STUN_HEADER_BYTES];
      if (zpsync_random_bytes(keepalive_tx_id, sizeof(keepalive_tx_id)) != 0) {
        memset(keepalive_tx_id, 0x3C, sizeof(keepalive_tx_id));
      }
      if (zpsync_stun_build_binding_request(keepalive_tx_id, sreq, sizeof(sreq)) > 0) {
        (void)zpsync_udp_sendto(sess_sock, 4, keepalive_stun_ip,
                                keepalive_stun_port, sreq, sizeof(sreq));
        have_keepalive_tx = true;
      }
      next_keepalive_tx = now + 15000ULL;
    }

    if (dht_active) {
      zpsync_dht_peer_s new_peers[16];
      int nnew = zpsync_dht_ctx_step(&dht_ctx, now, new_peers, 16);
      for (int p = 0; p < nnew; ++p) {
        const uint8_t *spub = probe.public_v4.valid ? probe.public_v4.addr : NULL;
        uint16_t sport = probe.public_v4.valid ? probe.public_v4.port : bound_port;
        bool is_loc = is_local_or_lan_ipv4(new_peers[p].ip);
        if (add_cand(cands, &cand_count, new_peers[p].ip, new_peers[p].port,
                     is_loc, bound_port, local_lan_ip, spub, sport, now)) {
          zp_logf(cfg, "DHT peer discovered: %u.%u.%u.%u:%u",
                  (unsigned)new_peers[p].ip[0], (unsigned)new_peers[p].ip[1],
                  (unsigned)new_peers[p].ip[2], (unsigned)new_peers[p].ip[3],
                  (unsigned)new_peers[p].port);
        }
      }
      if (now >= next_log_tx) {
        zp_logf(cfg, "DHT status: q=%u rx=%u ann=%u resp=%zu bits=%u syb=%u peers=%zu",
                (unsigned)dht_ctx.queries_sent, (unsigned)dht_ctx.replies_rx,
                (unsigned)dht_ctx.announces_sent, dht_ctx.responder_count,
                (unsigned)dht_ctx.best_prefix_bits,
                (unsigned)dht_ctx.sybils_filtered, dht_ctx.peer_count);
        next_log_tx = now + 3000ULL;
      }
      if (cfg->force_birthday && dht_ctx.peer_count > 0 && now - t0 >= 4000ULL) {
        break;
      }
    }

    /* Release stalled SYN_ACK lock after 2s so other candidates keep punching */
    if (sent_syn_ack && syn_ack_started_ms > 0 &&
        now >= syn_ack_started_ms + 2000ULL) {
      sent_syn_ack = false;
      active_peer_port = 0;
    }

    /* Send Layer-3 ICMP Sentinel once per remote non-local candidate */
    if (!cfg->disable_sentinel) {
      uint16_t sent_port = probe.public_v4.valid ? probe.public_v4.port : bound_port;
      for (size_t i = 0; i < cand_count; ++i) {
        if (!cands[i].is_local && !cands[i].sentinel_sent) {
          cands[i].sentinel_sent = true;
          uint32_t entropy =
              rudp_calc_entropy((uint16_t)(local_nonce & 0xFFFFU), 0, (uint16_t)i);
          zpsync_sentinel_info_s sinfo = {
              .timestamp_ms = now,
              .flow_entropy = entropy,
              .session_salt = (uint32_t)(local_nonce & 0xFFFFFFFFU),
              .udp_port = sent_port,
              .dscp = 46U,
              .flags = 1U};
          (void)zpsync_sentinel_send_v4(
              key, cands[i].ip, (uint16_t)(local_nonce & 0xFFFFU), 1U, &sinfo);
        }
      }
    }

    /* Punch candidates every 40ms (with +-1..16 neighborhood sweep on latest 4 WAN peers after 1.5s) */
    if (now >= next_punch_tx) {
      if (sent_syn_ack && active_peer_port > 0) {
        (void)zpsync_hs_send(sess_sock, 4, active_peer_addr, active_peer_port,
                             key, ZPSYNC_HS_TYPE_SYN_ACK, session_id,
                             local_nonce, eph_pub);
      } else {
        size_t wan_start = (cand_count > 4U) ? (cand_count - 4U) : 0U;
        for (size_t i = 0; i < cand_count; ++i) {
          uint8_t a16[16] = {0};
          memcpy(a16, cands[i].ip, 4);
          (void)zpsync_hs_send(sess_sock, 4, a16, cands[i].port, key,
                               ZPSYNC_HS_TYPE_SYN, 0, local_nonce, eph_pub);
          cands[i].last_syn_tx_ms = now;
          if (!cands[i].is_local && i >= wan_start &&
              now >= cands[i].discovered_ms + 1500ULL) {
            uint16_t d = (uint16_t)((cands[i].probe_delta % 16U) + 1U);
            cands[i].probe_delta = (uint16_t)(cands[i].probe_delta + 1U);
            if ((uint32_t)cands[i].port + d <= 65535U) {
              (void)zpsync_hs_send(sess_sock, 4, a16,
                                   (uint16_t)(cands[i].port + d), key,
                                   ZPSYNC_HS_TYPE_SYN, 0, local_nonce, eph_pub);
            }
            if ((uint32_t)cands[i].port >= 1024U + d) {
              (void)zpsync_hs_send(sess_sock, 4, a16,
                                   (uint16_t)(cands[i].port - d), key,
                                   ZPSYNC_HS_TYPE_SYN, 0, local_nonce, eph_pub);
            }
          }
        }
      }
      next_punch_tx = now + 40ULL;
    }

    /* Poll sess_sock and disc_sock concurrently */
    zpsync_sock_t pfds[2];
    int ptag[2];
    size_t pcount = 0;
    pfds[pcount] = sess_sock;
    ptag[pcount++] = 0;
    if (disc_sock != ZPSYNC_INVALID_SOCK) {
      pfds[pcount] = disc_sock;
      ptag[pcount++] = 1;
    }

    uint64_t now2 = zpsync_now_ms();
    if (now2 >= deadline) break;
    uint32_t rem = (uint32_t)(deadline - now2);
    uint32_t wait_ms = rem < 20U ? rem : 20U;
    uint8_t ready = 0;
    if (zpsync_poll_readable(pfds, pcount, wait_ms, &ready) > 0) {
      for (size_t i = 0; i < pcount; ++i) {
        if ((ready & (1U << i)) == 0) continue;

        if (ptag[i] == 1) {
          /* Drain encrypted LAN beacons */
          for (int drain = 0; drain < 256; ++drain) {
            uint8_t bwire[128];
            uint8_t bfam = 0, bip[16];
            uint16_t bport_src = 0;
            int bn = zpsync_udp_recvfrom(disc_sock, &bfam, bip, &bport_src, bwire,
                                         sizeof(bwire));
            if (bn < 0) break;
            if (bn == 0) continue;
            uint16_t announced_port = 0;
            uint8_t announced_lan[4] = {0};
            if (bfam == 4 &&
                zpsync_zcv_validate_lan_wire(bwire, (size_t)bn) == ZPSYNC_ZCV_OK &&
                parse_lan_beacon(key, bwire, (size_t)bn, local_nonce,
                                 &announced_port, announced_lan)) {
              const uint8_t *spub = probe.public_v4.valid ? probe.public_v4.addr : NULL;
              uint16_t sport = probe.public_v4.valid ? probe.public_v4.port : bound_port;
              bool local_lan_valid = (local_lan_ip[0] != 127U);
              bool same_host =
                  (bip[0] == 127U) ||
                  (local_lan_valid &&
                   (memcmp(bip, local_lan_ip, 4) == 0 ||
                    memcmp(announced_lan, local_lan_ip, 4) == 0));
              if (same_host) {
                static const uint8_t loop_v4[4] = {127, 0, 0, 1};
                if (add_cand(cands, &cand_count, loop_v4, announced_port, true,
                             bound_port, local_lan_ip, NULL, 0, now2)) {
                  zp_logf(cfg, "LAN peer discovered: 127.0.0.1:%u",
                          (unsigned)announced_port);
                }
              } else {
                if (add_cand(cands, &cand_count, bip, announced_port, true,
                             bound_port, local_lan_ip, spub, sport, now2)) {
                  zp_logf(cfg, "LAN peer discovered: %u.%u.%u.%u:%u",
                          (unsigned)bip[0], (unsigned)bip[1],
                          (unsigned)bip[2], (unsigned)bip[3],
                          (unsigned)announced_port);
                }
                (void)add_cand(cands, &cand_count, announced_lan, announced_port,
                               true, bound_port, local_lan_ip, spub, sport, now2);
              }
              next_punch_tx = 0; /* immediate SYN on newly discovered local peer */
            }
          }
        } else if (ptag[i] == 0) {
          /* Drain multiplexed handshake, STUN keepalive, and DHT KRPC datagrams */
          for (int drain = 0; drain < 256; ++drain) {
            uint8_t rx[ZPSYNC_DHT_MAX_PACKET];
            uint8_t rfam = 0, raddr[16];
            uint16_t rport = 0;
            int n = zpsync_udp_recvfrom(sess_sock, &rfam, raddr, &rport, rx,
                                        sizeof(rx));
            if (n < 0) break;
            if (n == 0) continue;
            zpsync_hs_msg_s msg;
            if (n > 0 &&
                zpsync_zcv_validate_hs_wire(rx, (size_t)n) == ZPSYNC_ZCV_OK &&
                zpsync_hs_open(key, rx, (size_t)n, &msg) == 0 &&
                msg.peer_nonce != local_nonce &&
                (msg.msg_type == ZPSYNC_HS_TYPE_SYN ||
                 msg.msg_type == ZPSYNC_HS_TYPE_SYN_ACK ||
                 msg.msg_type == ZPSYNC_HS_TYPE_ACK)) {
              uint64_t expected_sid = local_nonce ^ msg.peer_nonce;
              if (expected_sid == 0) expected_sid = 1ULL;
              if ((msg.msg_type == ZPSYNC_HS_TYPE_SYN_ACK ||
                   msg.msg_type == ZPSYNC_HS_TYPE_ACK) &&
                  msg.session_id != expected_sid) {
                continue;
              }
              if (msg.msg_type == ZPSYNC_HS_TYPE_ACK && !sent_syn_ack) {
                continue;
              }
              memcpy(active_peer_addr, raddr, 16);
              active_peer_port = rport;
              remote_nonce = msg.peer_nonce;
              memcpy(remote_eph_pub, msg.ephemeral_pub, ZPSYNC_X25519_BYTES);
              session_id = expected_sid;

              if (msg.msg_type == ZPSYNC_HS_TYPE_SYN) {
                if (!sent_syn_ack) {
                  syn_ack_started_ms = now2;
                  zp_logf(cfg, "Handshake SYN received from %u.%u.%u.%u:%u",
                          (unsigned)raddr[0], (unsigned)raddr[1],
                          (unsigned)raddr[2], (unsigned)raddr[3], (unsigned)rport);
                }
                sent_syn_ack = true;
                (void)zpsync_hs_send(sess_sock, 4, active_peer_addr,
                                     active_peer_port, key, ZPSYNC_HS_TYPE_SYN_ACK,
                                     session_id, local_nonce, eph_pub);
              } else if (msg.msg_type == ZPSYNC_HS_TYPE_SYN_ACK) {
                uint64_t syn_t = 0ULL;
                for (size_t c = 0; c < cand_count; ++c) {
                  if (memcmp(cands[c].ip, raddr, 4) == 0 &&
                      cands[c].last_syn_tx_ms > 0) {
                    syn_t = cands[c].last_syn_tx_ms;
                    break;
                  }
                }
                if (syn_t > 0 && now2 >= syn_t) {
                  win_rtt_ms = now2 - syn_t;
                  if (win_rtt_ms > 1000ULL) win_rtt_ms = 1000ULL;
                }
                (void)zpsync_hs_send(sess_sock, 4, active_peer_addr,
                                     active_peer_port, key, ZPSYNC_HS_TYPE_ACK,
                                     session_id, local_nonce, eph_pub);
                (void)zpsync_hs_send(sess_sock, 4, active_peer_addr,
                                     active_peer_port, key, ZPSYNC_HS_TYPE_ACK,
                                     session_id, local_nonce, eph_pub);
                (void)zpsync_hs_send(sess_sock, 4, active_peer_addr,
                                     active_peer_port, key, ZPSYNC_HS_TYPE_ACK,
                                     session_id, local_nonce, eph_pub);
                established = true;
                break;
              } else if (msg.msg_type == ZPSYNC_HS_TYPE_ACK) {
                if (syn_ack_started_ms > 0 && now2 >= syn_ack_started_ms) {
                  win_rtt_ms = now2 - syn_ack_started_ms;
                  if (win_rtt_ms > 1000ULL) win_rtt_ms = 1000ULL;
                }
                established = true;
                break;
              }
            } else if (have_keepalive_tx && n > 0 &&
                       zpsync_zcv_validate_stun_binding_response(
                           rx, (size_t)n, keepalive_tx_id) == ZPSYNC_ZCV_OK) {
              zpsync_mapped_addr_s ka_mapped;
              if (zpsync_stun_parse_binding_response(keepalive_tx_id, rx,
                                                     (size_t)n, &ka_mapped) == 0 &&
                  ka_mapped.valid && ka_mapped.family == 4) {
                have_keepalive_tx = false;
                if (ka_mapped.port != probe.public_v4.port ||
                    memcmp(ka_mapped.addr, probe.public_v4.addr, 4) != 0) {
                  probe.public_v4 = ka_mapped;
                  if (dht_active) {
                    dht_ctx.local_announce_port = ka_mapped.port;
                    memcpy(dht_ctx.self_public_ip, ka_mapped.addr, 4);
                    dht_ctx.self_public_port = ka_mapped.port;
                    for (size_t ri = 0; ri < dht_ctx.responder_count; ++ri) {
                      dht_ctx.responders[ri].announced = 0U;
                    }
                  }
                  zp_logf(cfg, "STUN keepalive remapped public %u.%u.%u.%u:%u",
                          (unsigned)ka_mapped.addr[0], (unsigned)ka_mapped.addr[1],
                          (unsigned)ka_mapped.addr[2], (unsigned)ka_mapped.addr[3],
                          (unsigned)ka_mapped.port);
                }
              }
            } else if (dht_active && rfam == 4 && n >= 2 &&
                       zpsync_zcv_validate_krpc_bencode(rx, (size_t)n) ==
                           ZPSYNC_ZCV_OK) {
              zpsync_dht_peer_s new_peers[16];
              int nnew = zpsync_dht_feed_packet(&dht_ctx, raddr, rport, rx,
                                                (size_t)n, now2, new_peers, 16);
              for (int p = 0; p < nnew; ++p) {
                const uint8_t *spub =
                    probe.public_v4.valid ? probe.public_v4.addr : NULL;
                uint16_t sport =
                    probe.public_v4.valid ? probe.public_v4.port : bound_port;
                bool is_loc = is_local_or_lan_ipv4(new_peers[p].ip);
                if (add_cand(cands, &cand_count, new_peers[p].ip,
                             new_peers[p].port, is_loc, bound_port,
                             local_lan_ip, spub, sport, now2)) {
                  zp_logf(cfg, "DHT peer discovered: %u.%u.%u.%u:%u",
                          (unsigned)new_peers[p].ip[0],
                          (unsigned)new_peers[p].ip[1],
                          (unsigned)new_peers[p].ip[2],
                          (unsigned)new_peers[p].ip[3],
                          (unsigned)new_peers[p].port);
                }
              }
            }
          }
          if (established) break;
        }
      }
      if (established) break;
    }
  }

  /* Snapshot any DHT peers before closing contexts */
  zpsync_dht_peer_s dht_peers[ZPSYNC_DHT_MAX_PEERS];
  size_t dht_peer_count = dht_active ? dht_ctx.peer_count : 0;
  if (dht_peer_count > ZPSYNC_DHT_MAX_PEERS) dht_peer_count = ZPSYNC_DHT_MAX_PEERS;
  if (dht_peer_count > 0) {
    memcpy(dht_peers, dht_ctx.peers, dht_peer_count * sizeof(dht_peers[0]));
  }
  if (dht_active) zpsync_dht_ctx_close(&dht_ctx);
  if (disc_sock != ZPSYNC_INVALID_SOCK) zpsync_sock_close(disc_sock);

  if (established) {
    if (zpsync_sock_connect_peer(sess_sock, 4, active_peer_addr, active_peer_port) != 0) {
      zpsync_sock_close(sess_sock);
      return -1;
    }
    uint64_t rtt = (win_rtt_ms > 0) ? win_rtt_ms : 1ULL;
    zpsync_punch_out_s pout;
    zpsync_punch_finalize_out(key, eph_priv, remote_eph_pub, local_nonce,
                              remote_nonce, session_id, sess_sock, 4,
                              active_peer_addr, bound_port, active_peer_port,
                              (uint32_t)rtt, &pout);
    zpsync_path_e path = is_local_or_lan_ipv4(active_peer_addr)
                             ? ZPSYNC_PATH_LOCAL_LAN
                             : ZPSYNC_PATH_IPV4_SENTINEL;
    return finalize_cruise_handoff(key, path, probe.nat_type, time_win, &pout,
                                   out_res);
  }

  zpsync_sock_close(sess_sock);

  /* Bounded Brique 4 Birthday Paradox fallback (up to 4 most recent peers x 3s) */
  if (probe.nat_type == ZPSYNC_NAT_SYMMETRIC || cfg->force_birthday) {
    uint32_t bd_ms = (punch_ms > 0 && punch_ms < 3000U) ? punch_ms : 3000U;
    size_t bd_lim = (dht_peer_count < 4U) ? dht_peer_count : 4U;
    for (size_t n = 0; n < bd_lim; ++n) {
      size_t idx = dht_peer_count - 1U - n;
      zpsync_punch_out_s pout;
      uint16_t pport =
          dht_peers[idx].port > 0 ? dht_peers[idx].port : target_port;
      if (zpsync_punch_ipv4_birthday(cfg->secret, cfg->secret_len, key,
                                     dht_peers[idx].ip, pport, 1,
                                     cfg->birthday_sockets, local_nonce, bd_ms,
                                     &pout) == 0) {
        return finalize_cruise_handoff(key, ZPSYNC_PATH_IPV4_BIRTHDAY,
                                       ZPSYNC_NAT_SYMMETRIC, time_win, &pout,
                                       out_res);
      }
    }
  }

  return -1;
}

int zpsync_hop_port(zpsync_result_s *res, const uint8_t *secret, size_t secret_len,
                    uint64_t new_epoch) {
  if (res == NULL || secret == NULL || secret_len == 0 ||
      res->sock == ZPSYNC_INVALID_SOCK) {
    return -1;
  }
  uint16_t hop_port = zpsync_derive_target_port(secret, secret_len, new_epoch);
  if (hop_port == 0) return -1;

  uint16_t bound = 0;
  zpsync_sock_t new_sock = zpsync_udp_open_session(res->family, hop_port, &bound, NULL);
  if (new_sock == ZPSYNC_INVALID_SOCK) return -1;

  if (zpsync_sock_connect_peer(new_sock, res->family, res->peer_addr, hop_port) != 0) {
    zpsync_sock_close(new_sock);
    return -1;
  }

  zpsync_sock_close(res->sock);
  res->sock = new_sock;
  res->local_port = bound;
  res->peer_port = hop_port;
  res->hop_epoch = new_epoch;
  return 0;
}

int zpsync_hop_make_before_break_ex(zpsync_result_s *res, const uint8_t *secret,
                                    size_t secret_len, uint64_t new_epoch,
                                    uint16_t local_port_override,
                                    uint16_t peer_port_override,
                                    uint32_t verify_timeout_ms) {
  if (res == NULL || secret == NULL || secret_len == 0 ||
      res->sock == ZPSYNC_INVALID_SOCK) {
    return -1;
  }
  uint8_t key[ZPSYNC_KEY_BYTES];
  if (zpsync_derive_session_key(secret, secret_len, key) != 0) return -1;

  uint16_t derived = zpsync_derive_target_port(secret, secret_len, new_epoch);
  if (derived == 0) return -1;
  uint16_t lport = local_port_override > 0 ? local_port_override : derived;
  uint16_t pport = peer_port_override > 0 ? peer_port_override : derived;

  uint16_t bound = 0;
  zpsync_sock_t new_sock = zpsync_udp_open_session(res->family, lport, &bound, NULL);
  if (new_sock == ZPSYNC_INVALID_SOCK) return -1;

  uint8_t nonce[ZPSYNC_NONCE_BYTES];
  uint8_t eph_pub[ZPSYNC_X25519_BYTES] = {0};
  if (zpsync_random_bytes(nonce, sizeof(nonce)) != 0) {
    zpsync_sock_close(new_sock);
    return -1;
  }
  uint8_t my_role_flag = res->local_is_initiator ? 1U : 2U;
  zpsync_hs_msg_s probe = {.msg_type = ZPSYNC_HS_TYPE_SYN,
                           .flags = my_role_flag,
                           .hop_epoch = (uint16_t)(new_epoch & 0xFFFFU),
                           .session_id = res->session_id,
                           .peer_nonce = res->session_id};
  memcpy(probe.ephemeral_pub, eph_pub, sizeof(eph_pub));
  uint8_t wire[ZPSYNC_HS_WIRE_BYTES];
  if (zpsync_hs_seal(key, nonce, &probe, wire, sizeof(wire)) < 0) {
    zpsync_sock_close(new_sock);
    return -1;
  }

  uint64_t deadline =
      zpsync_now_ms() + (verify_timeout_ms > 0 ? verify_timeout_ms : 250U);
  bool verified = false;
  uint64_t next_tx = 0;
  while (zpsync_now_ms() < deadline) {
    uint64_t now = zpsync_now_ms();
    if (now >= deadline) break;
    if (now >= next_tx) {
      zpsync_udp_sendto(new_sock, res->family, res->peer_addr, pport, wire,
                        sizeof(wire));
      next_tx = now + 25U;
    }
    uint8_t ready = 0;
    uint32_t rem = (uint32_t)(deadline - now);
    uint32_t wait_ms = rem < 15U ? rem : 15U;
    if (zpsync_poll_readable(&new_sock, 1, wait_ms, &ready) > 0 && (ready & 1U)) {
      for (int drain = 0; drain < 32; ++drain) {
        uint8_t rx[256];
        uint8_t rfam = 0, raddr[16];
        uint16_t rport = 0;
        int n = zpsync_udp_recvfrom(new_sock, &rfam, raddr, &rport, rx, sizeof(rx));
        if (n < 0) break;
        zpsync_hs_msg_s rep;
        if (n > 0 &&
            zpsync_zcv_validate_hs_wire(rx, (size_t)n) == ZPSYNC_ZCV_OK &&
            zpsync_hs_open(key, rx, (size_t)n, &rep) == 0 &&
            rep.session_id == res->session_id && rep.flags != my_role_flag &&
            rep.hop_epoch == (uint16_t)(new_epoch & 0xFFFFU)) {
          if (rport > 0U) pport = rport;
          if (rep.msg_type == ZPSYNC_HS_TYPE_SYN) {
            for (int k = 0; k < 2; ++k) {
              uint8_t ack_nonce[ZPSYNC_NONCE_BYTES];
              if (zpsync_random_bytes(ack_nonce, sizeof(ack_nonce)) == 0) {
                zpsync_hs_msg_s ack_msg = probe;
                ack_msg.msg_type = ZPSYNC_HS_TYPE_ACK;
                uint8_t ack_wire[ZPSYNC_HS_WIRE_BYTES];
                if (zpsync_hs_seal(key, ack_nonce, &ack_msg, ack_wire,
                                   sizeof(ack_wire)) > 0) {
                  zpsync_udp_sendto(new_sock, res->family, raddr, pport,
                                    ack_wire, sizeof(ack_wire));
                }
              }
            }
          }
          verified = true;
          break;
        }
      }
      if (verified) break;
    }
  }

  if (!verified ||
      zpsync_sock_connect_peer(new_sock, res->family, res->peer_addr, pport) != 0) {
    /* Old socket remains untouched — zero dropped frames */
    zpsync_sock_close(new_sock);
    return -1;
  }

  zpsync_sock_close(res->sock);
  res->sock = new_sock;
  res->local_port = bound;
  res->peer_port = pport;
  res->hop_epoch = new_epoch;
  return 0;
}

int zpsync_hop_make_before_break(zpsync_result_s *res, const uint8_t *secret,
                                 size_t secret_len, uint64_t new_epoch,
                                 uint32_t verify_timeout_ms) {
  return zpsync_hop_make_before_break_ex(res, secret, secret_len, new_epoch, 0, 0,
                                         verify_timeout_ms);
}

void zpsync_close(zpsync_result_s *res) {
  if (res == NULL) return;
  if (res->sock != ZPSYNC_INVALID_SOCK) {
    zpsync_sock_close(res->sock);
    res->sock = ZPSYNC_INVALID_SOCK;
  }
  rudp_crypto_wipe(&res->crypto);
}

const char *zpsync_path_name(zpsync_path_e path) {
  switch (path) {
    case ZPSYNC_PATH_IPV6_DIRECT: return "IPv6-Direct";
    case ZPSYNC_PATH_IPV4_SENTINEL: return "IPv4-ICMP-Sentinel";
    case ZPSYNC_PATH_IPV4_BIRTHDAY: return "IPv4-Birthday-Paradox";
    case ZPSYNC_PATH_MANUAL: return "Manual-Direct";
    case ZPSYNC_PATH_LOCAL_LAN: return "Local-LAN/Loopback";
    default: return "None";
  }
}

const char *zpsync_suite_name(zpsync_suite_e suite) {
  switch (suite) {
    case ZPSYNC_SUITE_PSK_CHACHA20: return "ChaCha20-Poly1305 (PSK)";
    case ZPSYNC_SUITE_X25519_PSK_CHACHA20: return "ChaCha20-Poly1305 (X25519 PFS + PSK)";
    case ZPSYNC_SUITE_HYBRID_PQC_RESERVED: return "ChaCha20-Poly1305 (Hybrid PQC)";
    default: return "Unknown";
  }
}
