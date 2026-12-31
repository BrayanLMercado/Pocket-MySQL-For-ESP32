This file constains an use example for this library, to read the full implementation of this example I´d suggest you to check the main.c file.

void vInsertTASK(void *pvParams) {
  const char cDevice[] = "123456789"; // Change this to your actual device identifier
    int iAdcRaw = 0;
    uint8_t u8Led = 0;
    int16_t i16Rssi = 0;
    char cSql[512];
    uint8_t u8Buffer[256];
    uint8_t u8Seq = 0;
    size_t xBlen = 0;
    int iSocket = -1;
    bool bOk = false;
    mysql_ok_t xResponse;

    mysql_handshake_t xHandshake;

    const TickType_t xPeriodTicks = pdMS_TO_TICKS(5 * 60 * 1000); // 5 minutos
    const TickType_t xRetryTicks  = pdMS_TO_TICKS(10 * 1000);     // 10 seconds in case of failure

    TickType_t last_wake = xTaskGetTickCount();

    while (1) {
        // Example Data Collection, Change this to your actual data collection logic
        vGetRssi(&i16Rssi);
        vGetIP();
        if (adc_oneshot_read(xAdc1Handle, ADC_CHANNEL_7, &iAdcRaw) != ESP_OK) {
            ESP_LOGW(TAG, "Error while reading ADC, using 0");
            iAdcRaw = 0;
        }
        u8Led = (iAdcRaw >= 2048) ? 1 : 0;

        int written = snprintf(cSql, sizeof(cSql),
            "INSERT INTO %s.%s (Device, RSSI, IP, LED, ADC) VALUES ('%s', %d, '%s', %d, %d);",
            MYSQL_DB, "data", cDevice, i16Rssi, cIpstr, u8Led, iAdcRaw);

        if (written < 0 || written >= (int)sizeof(cSql)) {
            ESP_LOGE(TAG, "Truncated Query");
            vTaskDelay(xRetryTicks);
            continue;
        }

        // Connect by TCP to MySQL server with timeout
        ESP_LOGI(TAG, "Connecting to MySQL %s:%d", MYSQL_HOST, MYSQL_PORT);
        iSocket = connect_mysql_tcp(MYSQL_HOST, MYSQL_PORT);
        if (iSocket < 0) {
            ESP_LOGE(TAG, "Failed to connect to MySQL port");
            vTaskDelay(xRetryTicks);
            continue;
        }
        set_socket_timeout(iSocket, 5);

        // Handshake and authentication
        bOk = false;
        do {
            if (read_packet(iSocket, u8Buffer, sizeof(u8Buffer), &u8Seq, &xBlen) != 0) {
                ESP_LOGE(TAG, "Failed to read handshake");
                break;
            }
            if (parse_handshake(u8Buffer, xBlen, &xHandshake) != 0) {
                ESP_LOGE(TAG, "Failed to parse handshake");
                break;
            }
            if (send_handshake_response(iSocket, &xHandshake, MYSQL_USER, MYSQL_PASSWD, MYSQL_DB) != 0) {
                ESP_LOGE(TAG, "MySQL login failed");
                break;
            }

            //  Execute Query
            ESP_LOGI(TAG, "Executing: %s", cSql);
            if (send_query_ext(iSocket, cSql, &xResponse, NULL, NULL) != 0) {
                ESP_LOGE(TAG, "Query failed");
                break;
            }

            ESP_LOGI(TAG, "Query OK (ID: %llu)", xResponse.last_insert_id);
            bOk = true;
        } while (0);

        // 5. Clean exit if sucessful, otherwise force close if failed
        if (bOk) {
            mysql_quit(iSocket);
            vTaskDelayUntil(&last_wake, xPeriodTicks);
        } else {
            close(iSocket);
            vTaskDelay(xRetryTicks);
            last_wake = xTaskGetTickCount();
        }
    }
}
