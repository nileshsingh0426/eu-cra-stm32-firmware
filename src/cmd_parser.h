#ifndef CMD_PARSER_H
#define CMD_PARSER_H

#include <stddef.h>

#define CMD_MAX_LEN 48

int cmd_parser_process(const char *raw_input, size_t max_buf_len);

#endif /* CMD_PARSER_H */
