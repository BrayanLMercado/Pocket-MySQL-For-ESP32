#include <string.h>
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_wifi.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "mbedtls/md.h" 
#include "esp_adc/adc_oneshot.h"
#include "esp_http_client.h"
#include "esp_sntp.h" 

#include "mySQL_TCP.h"

#define MYSQL_HOST      "example.com"
#define MYSQL_PORT      3306
#define MYSQL_USER      "user_example"
#define MYSQL_PASSWD    "password_example"
#define MYSQL_DB        "database_example"
#define IPSERVICE       "http://api.ipify.org"

#define WIFI_CONNECTED_BIT          BIT0
#define WIFI_FAIL_BIT               BIT1
#define EXAMPLE_ESP_MAXIMUM_RETRY   6
#define WIFI_SSID                   "ExampleSSID"
#define WIFI_PASS                   "ExamplePassword"

#define MAX_STRING_LENGTH 32

static const char *TAG = "SQL Example";
static EventGroupHandle_t xWifiEventGroup;
adc_oneshot_unit_handle_t xAdc1Handle;
static int s_retry_num = 0;

char cResponseBuffer[MAX_STRING_LENGTH]={0};
char cIpstr[MAX_STRING_LENGTH]={0};

static void vEventHandler(void* pvArg, esp_event_base_t xEventBase, int32_t i32EventId, void* pvEventData);
static void vGetRssi(int16_t* pi16Out_rssi);
static void vGetIP(void);
static esp_err_t xHttpEventHandler(esp_http_client_event_t *pxEvt);
void vInitAdc(void);
void vWifiInitSta(void);


void vInsertTASK(void* pvParams);
static void vEventHandler(void* pvArg, esp_event_base_t xEventBase, int32_t i32EventId, void* pvEventData);
static void vGetRssi(int16_t* pi16Out_rssi);
static void vGetIP(void);

void app_main(void)
{
    // Connect to Wi-Fi before starting the MySQL task
    ESP_LOGI(TAG, "Connecting to Wi-Fi...");
    xTaskCreate(vInsertTASK,"INSERT",4096,NULL,15,NULL);

}

static void set_socket_timeout(int sock, int timeout_sec) {
    struct timeval xTv = {
        .tv_sec = timeout_sec,
        .tv_usec = 0
    };
    setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &xTv, sizeof(xTv));
    setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &xTv, sizeof(xTv));
}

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

void vInitAdc(void){
    adc_oneshot_unit_init_cfg_t init_config1 = {
        .unit_id = ADC_UNIT_1,
    };
    ESP_ERROR_CHECK(adc_oneshot_new_unit(&init_config1, &xAdc1Handle));
    adc_oneshot_chan_cfg_t config = {
        .atten = ADC_ATTEN_DB_12,
        .bitwidth = ADC_BITWIDTH_DEFAULT,
    };
    ESP_ERROR_CHECK(adc_oneshot_config_channel(xAdc1Handle, ADC_CHANNEL_7, &config));    
}

static void vGetRssi(int16_t* pi16Out_rssi){
    wifi_ap_record_t xAp = {0};
    esp_wifi_sta_get_ap_info(&xAp);
    *pi16Out_rssi = xAp.rssi;
}

static esp_err_t xHttpEventHandler(esp_http_client_event_t *pxEvt){
    switch (pxEvt->event_id) {
        case HTTP_EVENT_ON_DATA:
            if (pxEvt->data_len + strlen(cResponseBuffer) < sizeof(cResponseBuffer))
                strncat(cResponseBuffer, (char *)pxEvt->data, pxEvt->data_len);
            break;

        case HTTP_EVENT_ON_FINISH:{
            ESP_LOGI("IP", "Public IP: %s", cResponseBuffer);
            sprintf(cIpstr,"%s",cResponseBuffer);
            memset(cResponseBuffer, 0, sizeof(cResponseBuffer));
            break;
        }
        default:
            break;
    }
    return ESP_OK;
}

static void vGetIP(void){
    esp_err_t xErr;
    esp_http_client_config_t xHTTPConfig = {
        .url = IPSERVICE,
        .event_handler=xHttpEventHandler,
        .timeout_ms = 10000,
    };

    esp_http_client_handle_t client = esp_http_client_init(&xHTTPConfig);
    xErr = esp_http_client_perform(client);

    if (xErr != ESP_OK)
        ESP_LOGE(TAG, "Error in HTTP request: %s", esp_err_to_name(xErr));
    esp_http_client_cleanup(client);
}

static void vEventHandler(void* pvArg, esp_event_base_t xEventBase, int32_t i32EventId, void* pvEventData){
    if (xEventBase == WIFI_EVENT && i32EventId == WIFI_EVENT_STA_START) {
        esp_wifi_connect();
    } else if (xEventBase == WIFI_EVENT && i32EventId == WIFI_EVENT_STA_DISCONNECTED) {
        if (s_retry_num < EXAMPLE_ESP_MAXIMUM_RETRY) {
            esp_wifi_connect();
            s_retry_num++;
            ESP_LOGI(TAG, "retry to connect to the AP");
        } else {
            xEventGroupSetBits(xWifiEventGroup, WIFI_FAIL_BIT);
        }
        ESP_LOGI(TAG,"connect to the AP fail");
    } else if (xEventBase == IP_EVENT && i32EventId == IP_EVENT_STA_GOT_IP) {
        ip_event_got_ip_t* event = (ip_event_got_ip_t*) pvEventData;
        ESP_LOGI(TAG, "got ip:" IPSTR, IP2STR(&event->ip_info.ip));
        s_retry_num = 0;
        xEventGroupSetBits(xWifiEventGroup, WIFI_CONNECTED_BIT);
    }
}

void vWifiInitSta(void){
    xWifiEventGroup = xEventGroupCreate();

    ESP_ERROR_CHECK(esp_netif_init());

    ESP_ERROR_CHECK(esp_event_loop_create_default());
    esp_netif_create_default_wifi_sta();

    wifi_init_config_t xWifiInitCfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&xWifiInitCfg));

    esp_event_handler_instance_t xInstanceAnyId;
    esp_event_handler_instance_t xInstanceGotIp;
    ESP_ERROR_CHECK(esp_event_handler_instance_register(WIFI_EVENT,
                                                        ESP_EVENT_ANY_ID,
                                                        &vEventHandler,
                                                        NULL,
                                                        &xInstanceAnyId));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(IP_EVENT,
                                                        IP_EVENT_STA_GOT_IP,
                                                        &vEventHandler,
                                                        NULL,
                                                        &xInstanceGotIp));

    wifi_config_t xWifiConfig = {
        .sta = {
            .ssid = WIFI_SSID,
            .password = WIFI_PASS,
            .threshold.authmode = WIFI_AUTH_WPA2_PSK,
        },
    };
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA) );
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_STA, &xWifiConfig) );
    ESP_ERROR_CHECK(esp_wifi_start());

    ESP_LOGI(TAG, "wifi_init_sta finished.");
    EventBits_t xBits = xEventGroupWaitBits(xWifiEventGroup,
            WIFI_CONNECTED_BIT | WIFI_FAIL_BIT,
            pdFALSE,
            pdFALSE,
            portMAX_DELAY);
            
    if (xBits & WIFI_CONNECTED_BIT) {
        ESP_LOGI(TAG, "connected to ap SSID:%s password:%s",
                 WIFI_SSID, WIFI_PASS);
    } else if (xBits & WIFI_FAIL_BIT) {
        ESP_LOGI(TAG, "Failed to connect to SSID:%s, password:%s",
                 WIFI_SSID, WIFI_PASS);
    } else {
        ESP_LOGE(TAG, "UNEXPECTED EVENT");
    }
}