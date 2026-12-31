/*
    * MySQL TCP Client for ESP32
    * This code provides a basic implementation of a MySQL client over TCP for the ESP32 platform.
    * It includes functions to connect to a MySQL server, send queries, and handle responses.
    *
    Developer: Brayan Lopez Mercado
    Date: 2026-12-30

    WARNING: This code is provided as-is, without any warranty. Use at your own risk.

    Header File: mySQL_TCP.h | Contains function declarations and data structures for MySQL TCP client operations.
*/
#pragma once

#include <string.h>
#include <stdlib.h>
#include <inttypes.h>
#include <sys/socket.h>
#include <sys/param.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <unistd.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_event.h"
#include "esp_log.h"
#include "nvs_flash.h"
#include "esp_netif.h"
#include "mbedtls/md.h"
#include "esp_sntp.h"

#define CLIENT_LONG_PASSWORD        0x00000001
#define CLIENT_LONG_FLAG            0x00000004
#define CLIENT_CONNECT_WITH_DB      0x00000008
#define CLIENT_PROTOCOL_41          0x00000200
#define CLIENT_SECURE_CONNECTION    0x00008000
#define CLIENT_PLUGIN_AUTH          0x00080000

// Comandos MySQL
#define COM_QUIT    0x01
#define COM_INIT_DB 0x02
#define COM_QUERY   0x03
#define COM_PING    0x0E

#define MYSQL_MAX_COLS 32
#define MYSQL_BUF_SIZE 1024

typedef struct {
    uint8_t protocol_version;
    char server_version[64];
    uint32_t connection_id;
    uint8_t auth_plugin_data_part1[8];
    uint16_t capability_flags_low;
    uint8_t character_set;
    uint16_t status_flags;
    uint16_t capability_flags_high;
    uint8_t auth_plugin_data_len;
    uint8_t auth_plugin_data_part2[13];
    char auth_plugin_name[32];
    uint32_t capability_flags;
    uint8_t scramble[20];
    size_t scramble_len;
} mysql_handshake_t;

typedef struct {
    uint64_t affected_rows;
    uint64_t last_insert_id;
    uint16_t status_flags;
    uint16_t warnings;
} mysql_ok_t;

typedef void (*mysql_row_cb_t)(int num_cols, char **cols, void *user_ctx);

int read_packet(int sock, uint8_t *buf, size_t bufsize, uint8_t *seq, size_t *payload_len);
int write_packet(int sock, const uint8_t *payload, size_t len, uint8_t seq);
int sha1(const uint8_t *in, size_t inlen, uint8_t out[20]);
int mysql_native_password_token(const char *password, const uint8_t *seed, size_t seed_len, uint8_t out[20]);
int parse_handshake(const uint8_t *p, size_t len, mysql_handshake_t *hs);
size_t put_str_null(uint8_t *buf, const char *s);
size_t put_lenenc_str(uint8_t *buf, const uint8_t *data, size_t n);
int send_handshake_response(int sock, const mysql_handshake_t *hs, const char *user, const char *pass, const char *db);
int send_query(int sock, const char *sql);
int connect_mysql_tcp(const char *host, uint16_t port);

int send_query_ext(int sock, const char *sql, mysql_ok_t *ok_out, mysql_row_cb_t row_cb, void *user_ctx);
int mysql_ping(int sock);
int mysql_quit(int sock);
int mysql_init_db(int sock, const char *db);
size_t mysql_escape_string(char *dst, size_t dst_size, const char *src);