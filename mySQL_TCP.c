/*
    * MySQL TCP Client for ESP32
    * This code provides a basic implementation of a MySQL client over TCP for the ESP32 platform.
    * It includes functions to connect to a MySQL server, send queries, and handle responses.
    *
    Developer: Brayan Lopez Mercado
    Date: 2026-12-30

    WARNING: This code is provided as-is, without any warranty. Use at your own risk.
    
    Header File: mySQL_TCP.c | Contains the implementation of MySQL TCP client operations.
*/

// ---- MySQL Protocol ----
#include "mySQL_TCP.h"
const char* TAG = "MySQL_For_ESP32";

// IO: Read a MySQL package (length 3 bytes + seq 1 byte + payload)
int read_packet(int sock, uint8_t *buf, size_t bufsize, uint8_t *seq, size_t *payload_len) {
    uint8_t header[4];
    ssize_t n = recv(sock, header, 4, MSG_WAITALL);
    if (n != 4) return -1;
    uint32_t len = header[0] | (header[1] << 8) | (header[2] << 16);
    if (seq) *seq = header[3];
    if (len > bufsize) return -2;
    n = recv(sock, buf, len, MSG_WAITALL);
    if (n != (ssize_t)len) return -3;
    if (payload_len) *payload_len = len;
    return 0;
}

int write_packet(int sock, const uint8_t *payload, size_t len, uint8_t seq) {
    uint8_t header[4];
    header[0] = len & 0xFF;
    header[1] = (len >> 8) & 0xFF;
    header[2] = (len >> 16) & 0xFF;
    header[3] = seq;
    if (send(sock, header, 4, 0) != 4) return -1;
    if (send(sock, payload, len, 0) != (ssize_t)len) return -2;
    return 0;
}

int sha1(const uint8_t *in, size_t inlen, uint8_t out[20]) {
    int ret;
    mbedtls_md_context_t ctx;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    mbedtls_md_init(&ctx);
    if ((ret = mbedtls_md_setup(&ctx, info, 0)) != 0) return ret;
    mbedtls_md_starts(&ctx);
    mbedtls_md_update(&ctx, in, inlen);
    mbedtls_md_finish(&ctx, out);
    mbedtls_md_free(&ctx);
    return 0;
}

// Token mysql_native_password: SHA1(pwd) XOR SHA1( seed + SHA1( SHA1(pwd) ) )
int mysql_native_password_token(const char *password, const uint8_t *seed, size_t seed_len, uint8_t out[20]) {
    uint8_t sha1_pass[20], sha1_sha1_pass[20];
    if (sha1((const uint8_t*)password, strlen(password), sha1_pass) != 0) return -1;
    if (sha1(sha1_pass, 20, sha1_sha1_pass) != 0) return -2;

    uint8_t tmp[20];
    mbedtls_md_context_t ctx;
    const mbedtls_md_info_t *info = mbedtls_md_info_from_type(MBEDTLS_MD_SHA1);
    mbedtls_md_init(&ctx);
    if (mbedtls_md_setup(&ctx, info, 0) != 0) { mbedtls_md_free(&ctx); return -3; }
    mbedtls_md_starts(&ctx);
    mbedtls_md_update(&ctx, seed, seed_len);
    mbedtls_md_update(&ctx, sha1_sha1_pass, 20);
    mbedtls_md_finish(&ctx, tmp);
    mbedtls_md_free(&ctx);

    for (int i = 0; i < 20; ++i) out[i] = tmp[i] ^ sha1_pass[i];
    return 0;
}

int parse_handshake(const uint8_t *p, size_t len, mysql_handshake_t *hs) {
    memset(hs, 0, sizeof(*hs));
    const uint8_t *ptr = p, *end = p + len;
    if (ptr >= end) return -1;
    hs->protocol_version = *ptr++;
    size_t svlen = strnlen((const char*)ptr, end - ptr);
    if (ptr + svlen + 1 > end) return -2;
    strncpy(hs->server_version, (const char*)ptr, sizeof(hs->server_version) - 1);
    ptr += svlen + 1;
    if (ptr + 4 + 8 + 1 + 2 > end) return -3;
    hs->connection_id = ptr[0] | (ptr[1] << 8) | (ptr[2] << 16) | (ptr[3] << 24);
    ptr += 4;
    memcpy(hs->auth_plugin_data_part1, ptr, 8); ptr += 8;
    ptr++; // filler
    hs->capability_flags_low = ptr[0] | (ptr[1] << 8); ptr += 2;
    if (ptr >= end) return 0;
    if (ptr + 1 + 2 + 2 > end) return -4;
    hs->character_set = *ptr++;
    hs->status_flags = ptr[0] | (ptr[1] << 8); ptr += 2;
    hs->capability_flags_high = ptr[0] | (ptr[1] << 8); ptr += 2;
    hs->capability_flags = hs->capability_flags_low | ((uint32_t)hs->capability_flags_high << 16);

    uint8_t auth_len = 0;
    if (hs->capability_flags & CLIENT_PLUGIN_AUTH) {
        if (ptr >= end) return -5;
        auth_len = *ptr++;
    } else {
        ptr++;
    }
    if (ptr + 10 > end) return -6;
    ptr += 10;

    size_t part2_len = 0;
    if (hs->capability_flags & CLIENT_SECURE_CONNECTION) {
        part2_len = MAX(13, auth_len - 8);
        if (ptr + part2_len > end) part2_len = end - ptr;
        memcpy(hs->auth_plugin_data_part2, ptr, part2_len);
        ptr += part2_len;
    }
    if (hs->capability_flags & CLIENT_PLUGIN_AUTH) {
        size_t nlen = (size_t)(end - ptr);
        size_t pn = strnlen((const char*)ptr, nlen);
        if (ptr + pn + 1 <= end) {
            strncpy(hs->auth_plugin_name, (const char*)ptr, sizeof(hs->auth_plugin_name) - 1);
            ptr += pn + 1;
        }
    }

    uint8_t seed[20];
    memcpy(seed, hs->auth_plugin_data_part1, 8);
    size_t seed2 = (part2_len >= 13) ? 12 : part2_len;
    for (size_t i = 0; i < seed2; ++i) seed[8 + i] = hs->auth_plugin_data_part2[i];
    hs->scramble_len = 8 + seed2;
    memcpy(hs->scramble, seed, hs->scramble_len);

    return 0;
}

size_t put_str_null(uint8_t *buf, const char *s) {
    size_t n = strlen(s);
    memcpy(buf, s, n);
    buf[n] = 0;
    return n + 1;
}

size_t put_lenenc_str(uint8_t *buf, const uint8_t *data, size_t n) {
    if (n < 251) {
        buf[0] = (uint8_t)n;
        memcpy(buf + 1, data, n);
        return 1 + n;
    }
    buf[0] = (uint8_t)n;
    memcpy(buf + 1, data, n);
    return 1 + n;
}

// ---- Helper Decoders ----

static int read_lenenc_int(const uint8_t **ptr, const uint8_t *end, uint64_t *out) {
    if (*ptr >= end) return -1;
    uint8_t first = *(*ptr)++;
    if (first < 0xFB) {
        *out = first;
        return 0;
    } else if (first == 0xFC) {
        if (*ptr + 2 > end) return -1;
        *out = (*ptr)[0] | ((uint64_t)(*ptr)[1] << 8);
        *ptr += 2;
        return 0;
    } else if (first == 0xFD) {
        if (*ptr + 3 > end) return -1;
        *out = (*ptr)[0] | ((uint64_t)(*ptr)[1] << 8) | ((uint64_t)(*ptr)[2] << 16);
        *ptr += 3;
        return 0;
    } else if (first == 0xFE) {
        if (*ptr + 8 > end) return -1;
        uint64_t v = 0;
        for (int i = 0; i < 8; i++) v |= ((uint64_t)(*ptr)[i] << (8 * i));
        *out = v;
        *ptr += 8;
        return 0;
    }
    return -1; // 0xFB (NULL) o 0xFF are not valid for length-encoded integers
}

static void parse_ok_packet(const uint8_t *buf, size_t len, mysql_ok_t *ok) {
    if (!ok || len < 3) return;
    memset(ok, 0, sizeof(*ok));
    const uint8_t *ptr = buf + 1; // saltar 0x00
    const uint8_t *end = buf + len;
    if (read_lenenc_int(&ptr, end, &ok->affected_rows) != 0) return;
    if (read_lenenc_int(&ptr, end, &ok->last_insert_id) != 0) return;
    if (ptr + 4 <= end) {
        ok->status_flags = ptr[0] | (ptr[1] << 8);
        ok->warnings     = ptr[2] | (ptr[3] << 8);
    }
}

static void log_err_packet(const uint8_t *buf, size_t len) {
    if (len < 3) {
        ESP_LOGE(TAG, "Incomplete ERR_Packet");
        return;
    }
    uint16_t err_code = buf[1] | (buf[2] << 8);
    const char *msg = (const char *)(buf + 3);
    size_t msg_len = len - 3;

    // If it includes SQLState (#XXXXX), skip it to display the clean message
    if (msg_len >= 6 && msg[0] == '#') {
        msg += 6;
        msg_len -= 6;
    }
    ESP_LOGE(TAG, "MySQL Error %u: %.*s", err_code, (int)msg_len, msg);
}

int send_handshake_response(int sock, const mysql_handshake_t *hs, const char *user, const char *pass, const char *db) {
    uint32_t caps = CLIENT_LONG_PASSWORD | CLIENT_LONG_FLAG | CLIENT_PROTOCOL_41 | CLIENT_SECURE_CONNECTION | CLIENT_PLUGIN_AUTH | CLIENT_CONNECT_WITH_DB;
    uint32_t max_packet_size = 1024 * 1024;
    uint8_t charset = 45;

    uint8_t token[20];
    if (mysql_native_password_token(pass, hs->scramble, hs->scramble_len, token) != 0) {
        ESP_LOGE(TAG, "Failed at generating token auth");
        return -1;
    }

    uint8_t payload[512];
    uint8_t *p = payload;

    memcpy(p, &caps, 4); p += 4;
    memcpy(p, &max_packet_size, 4); p += 4;
    *p++ = charset;
    memset(p, 0, 23); p += 23;
    p += put_str_null(p, user);
    *p++ = sizeof(token);
    memcpy(p, token, sizeof(token)); p += sizeof(token);
    p += put_str_null(p, db);
    p += put_str_null(p, "mysql_native_password");

    if (write_packet(sock, payload, p - payload, 1) != 0) return -2;

    uint8_t buf[256], seq = 0; size_t blen = 0;
    if (read_packet(sock, buf, sizeof(buf), &seq, &blen) != 0) return -3;
    if (blen == 0) return -4;
    if (buf[0] == 0x00) {
        ESP_LOGI(TAG, "Authenticated in MySQL");
        return 0;
    } else if (buf[0] == 0xFE) {
        ESP_LOGE(TAG, "Auth switch request (caching_sha2?)");
        return -5;
    } else if (buf[0] == 0xFF) {
        log_err_packet(buf, blen);
        return -6;
    }
    ESP_LOGE(TAG, "Unexpected Answer login: 0x%02X", buf[0]);
    return -7;
}

// ---- (INSERT, UPDATE, DELETE, SELECT, SHOW, etc.) ----

int send_query_ext(int sock, const char *sql, mysql_ok_t *ok_out, mysql_row_cb_t row_cb, void *user_ctx) {
    size_t sql_len = strlen(sql);
    if (sql_len + 1 > MYSQL_BUF_SIZE) {
        ESP_LOGE(TAG, "Query demasiado larga (%u bytes)", (unsigned)sql_len);
        return -1;
    }

    uint8_t *buf = malloc(MYSQL_BUF_SIZE);
    if (!buf) return -1;

    buf[0] = COM_QUERY;
    memcpy(buf + 1, sql, sql_len);
    if (write_packet(sock, buf, 1 + sql_len, 0) != 0) {
        free(buf);
        return -2;
    }

    uint8_t seq = 0;
    size_t blen = 0;
    if (read_packet(sock, buf, MYSQL_BUF_SIZE, &seq, &blen) != 0 || blen == 0) {
        free(buf);
        return -3;
    }

    // Case 1: OK_Packet (INSERT, UPDATE, DELETE, CREATE, etc.)
    if (buf[0] == 0x00) {
        parse_ok_packet(buf, blen, ok_out);
        free(buf);
        return 0;
    }

    // Case 2: ERR_Packet
    if (buf[0] == 0xFF) {
        log_err_packet(buf, blen);
        free(buf);
        return -4;
    }

    // Case 3: Result Set (SELECT, SHOW, DESCRIBE)
    const uint8_t *ptr = buf;
    uint64_t num_cols = 0;
    if (read_lenenc_int(&ptr, buf + blen, &num_cols) != 0 || num_cols == 0) {
        free(buf);
        return -5;
    }

    // Read and discard the N column definition packets
    for (uint64_t i = 0; i < num_cols; i++) {
        if (read_packet(sock, buf, MYSQL_BUF_SIZE, &seq, &blen) != 0) {
            free(buf);
            return -6;
        }
    }

    // Read EOF packet after column definitions
    if (read_packet(sock, buf, MYSQL_BUF_SIZE, &seq, &blen) != 0 || !(blen < 9 && buf[0] == 0xFE)) {
        free(buf);
        return -7;
    }

    // Read rows until EOF (0xFE) or ERR (0xFF)
    char *str_buf = malloc(MYSQL_BUF_SIZE + MYSQL_MAX_COLS);
    char *cols[MYSQL_MAX_COLS];
    if (!str_buf) {
        free(buf);
        return -8;
    }

    int ret = 0;
    while (1) {
        if (read_packet(sock, buf, MYSQL_BUF_SIZE, &seq, &blen) != 0) {
            ret = -9;
            break;
        }
        if (blen > 0 && buf[0] == 0xFF) {
            log_err_packet(buf, blen);
            ret = -10;
            break;
        }
        if (blen < 9 && buf[0] == 0xFE) {
            break; // Result Set End (EOF)
        }

        if (row_cb) {
            const uint8_t *rptr = buf;
            const uint8_t *rend = buf + blen;
            char *dst = str_buf;
            int parsed_cols = (num_cols > MYSQL_MAX_COLS) ? MYSQL_MAX_COLS : (int)num_cols;

            for (int c = 0; c < parsed_cols; c++) {
                if (rptr >= rend) {
                    cols[c] = NULL;
                    continue;
                }
                if (*rptr == 0xFB) { // NULL in MySQL
                    rptr++;
                    cols[c] = NULL;
                } else {
                    uint64_t flen = 0;
                    if (read_lenenc_int(&rptr, rend, &flen) != 0 || rptr + flen > rend) {
                        cols[c] = NULL;
                        break;
                    }
                    cols[c] = dst;
                    memcpy(dst, rptr, flen);
                    dst[flen] = '\0';
                    dst += flen + 1;
                    rptr += flen;
                }
            }
            row_cb(parsed_cols, cols, user_ctx);
        }
    }

    free(str_buf);
    free(buf);
    return ret;
}

int send_query(int sock, const char *sql) {
    return send_query_ext(sock, sql, NULL, NULL, NULL);
}

// ---- Session Commands ----

int mysql_ping(int sock) {
    uint8_t cmd = COM_PING;
    if (write_packet(sock, &cmd, 1, 0) != 0) return -1;
    uint8_t buf[64], seq; size_t blen;
    if (read_packet(sock, buf, sizeof(buf), &seq, &blen) != 0) return -2;
    return (blen > 0 && buf[0] == 0x00) ? 0 : -3;
}

int mysql_quit(int sock) {
    uint8_t cmd = COM_QUIT;
    write_packet(sock, &cmd, 1, 0);
    return close(sock);
}

int mysql_init_db(int sock, const char *db) {
    size_t len = strlen(db);
    if (len + 1 > 128) return -1;
    uint8_t payload[128];
    payload[0] = COM_INIT_DB;
    memcpy(payload + 1, db, len);
    if (write_packet(sock, payload, 1 + len, 0) != 0) return -2;

    uint8_t buf[128], seq; size_t blen;
    if (read_packet(sock, buf, sizeof(buf), &seq, &blen) != 0) return -3;
    if (blen > 0 && buf[0] == 0x00) return 0;
    if (blen > 0 && buf[0] == 0xFF) log_err_packet(buf, blen);
    return -4;
}

// ---- Basic String Escaping ----

size_t mysql_escape_string(char *dst, size_t dst_size, const char *src) {
    if (dst_size == 0) return 0;
    size_t j = 0;
    for (size_t i = 0; src[i] != '\0' && j + 1 < dst_size; i++) {
        char c = src[i];
        char esc = 0;
        if (c == '\'' || c == '\"' || c == '\\') esc = c;
        else if (c == '\n') esc = 'n';
        else if (c == '\r') esc = 'r';

        if (esc) {
            if (j + 2 >= dst_size) break;
            dst[j++] = '\\';
            dst[j++] = esc;
        } else {
            dst[j++] = c;
        }
    }
    dst[j] = '\0';
    return j;
}

int connect_mysql_tcp(const char *host, uint16_t port) {
    int sock = -1;
    struct addrinfo hints;
    struct addrinfo *res = NULL;

    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_INET;
    hints.ai_socktype = SOCK_STREAM;

    char port_str[6];
    snprintf(port_str, sizeof(port_str), "%u", port);

    ESP_LOGI(TAG, "Resolving host: %s", host);
    int err = getaddrinfo(host, port_str, &hints, &res);
    if (err != 0 || res == NULL) {
        ESP_LOGE(TAG, "DNS lookup failed for %s", host);
        return -1;
    }

    sock = socket(res->ai_family, res->ai_socktype, res->ai_protocol);
    if (sock < 0) {
        ESP_LOGE(TAG, "Socket could not be created");
        freeaddrinfo(res);
        return -2;
    }

    ESP_LOGI(TAG, "Connecting to %s:%u", host, port);
    if (connect(sock, res->ai_addr, res->ai_addrlen) != 0) {
        ESP_LOGE(TAG, "Connection Error");
        close(sock);
        freeaddrinfo(res);
        return -3;
    }

    freeaddrinfo(res);
    return sock;
}