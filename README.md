This file constains an use example for this library, to read the full implementation of this example I´d suggest you to check the main.c file.

void vInsertTASK(void *pvParams) {
    char device[] = "1280838";
    int adc_raw; 
    int led;
    int sock;
    int rssi;
    char sql[512];
    uint8_t buf[256]; 
    uint8_t seq; 
    size_t blen;
    mysql_handshake_t hs;

    while(1){
        ESP_LOGI(TAG, "Conectando a MySQL %s:%d", MYSQL_HOST, MYSQL_PORT);
        sock = connect_mysql_tcp(MYSQL_HOST, MYSQL_PORT);
        if (sock < 0) {
            ESP_LOGE(TAG, "No se pudo conectar al puerto MySQL");
            vTaskDelay(10000/portTICK_PERIOD_MS);
        }
        if (read_packet(sock, buf, sizeof(buf), &seq, &blen) != 0) {
            ESP_LOGE(TAG, "Fallo en la lectura del handshake");
            close(sock);
        }
        if (parse_handshake(buf, blen, &hs) != 0) {
            ESP_LOGE(TAG, "Fallo en el parseo del handshake");
            close(sock);
        }

        if (send_handshake_response(sock, &hs, MYSQL_USER, MYSQL_PASSWD, MYSQL_DB) != 0) {
            ESP_LOGE(TAG, "Login MySQL falló");
            close(sock);
        }
        get_rssi(&rssi);
        getIP();
        adc_oneshot_read(adc1_handle,ADC_CHANNEL_7,&adc_raw);
        if(adc_raw>=2048)
            led=1;
        else
            led=0;

        snprintf(sql, sizeof(sql),
                "INSERT INTO %s.%s (Device, RSSI, IP, LED, ADC) VALUES ('%s', %d, '%s', %d, %d);",
                MYSQL_DB, "data", device, rssi, ipstr, led, adc_raw);

        ESP_LOGI(TAG, "Ejecutando: %s", sql);
        if (send_query(sock, sql) != 0) {
            ESP_LOGE(TAG, "INSERT falló");
        } else {
            ESP_LOGI(TAG, "INSERT OK");
        }
        close(sock);
        vTaskDelay((5*60000)/portTICK_PERIOD_MS);
    }
}
