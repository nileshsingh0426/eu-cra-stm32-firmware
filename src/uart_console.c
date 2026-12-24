#include "uart_console.h"
#include "cmd_parser.h"
#include <zephyr/kernel.h>
#include <zephyr/console/console.h>
#include <zephyr/sys/printk.h>
#include <string.h>

#define UART_THREAD_STACK_SIZE 2048
#define UART_THREAD_PRIORITY   7

static void uart_rx_thread(void *p1, void *p2, void *p3)
{
    ARG_UNUSED(p1);
    ARG_UNUSED(p2);
    ARG_UNUSED(p3);

    console_getline_init();
    printk("[UART] Interactive security console ready (115200 8N1). Type HELP.\n");

    while (1) {
        printk("stm32-cra> ");
        char *line = console_getline();
        if (line == NULL) {
            continue;
        }

        size_t len = strnlen(line, CMD_MAX_LEN);
        while (len > 0 && (line[len - 1] == '\r' || line[len - 1] == '\n' || line[len - 1] == ' ')) {
            line[len - 1] = '\0';
            len--;
        }

        if (len > 0) {
            cmd_parser_process(line, CMD_MAX_LEN);
        }
    }
}

K_THREAD_DEFINE(uart_console_tid, UART_THREAD_STACK_SIZE,
                uart_rx_thread, NULL, NULL, NULL,
                UART_THREAD_PRIORITY, 0, K_TICKS_FOREVER);

void uart_console_start(void)
{
    k_thread_start(uart_console_tid);
}
