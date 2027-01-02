#include "ares_private.h"
#include <stdint.h>
#include <stdlib.h>

static void roundtrip(ares_dns_record_t *rec) {
  ares_buf_t *buf = ares_buf_create();
  ares_dns_record_t *rec2 = NULL;
  const unsigned char *out;
  size_t len = 0;
  if (buf == NULL) {
    return;
  }
  if (ares_dns_write_buf_tcp_padded(rec, buf) == ARES_SUCCESS) {
    out = ares_buf_peek(buf, &len);
    if (out != NULL && len >= 2 && len - 2 <= 65535) {
      if (ares_dns_parse(out + 2, len - 2, 0, &rec2) == ARES_SUCCESS) {
        (void)ares_dns_record_restore_case(rec2, "www.example.com");
        ares_dns_record_destroy(rec2);
        rec2 = NULL;
      }
    }
  }
  ares_buf_destroy(buf);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ares_dns_record_t *rec = NULL;
  ares_dns_record_t *dup = NULL;

  if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) {
    return 0;
  }
  if (ares_dns_parse(data, size, 0, &rec) == ARES_SUCCESS && rec != NULL) {
    roundtrip(rec);
    if (ares_dns_record_duplicate_ex(&dup, rec) == ARES_SUCCESS && dup != NULL) {
      roundtrip(dup);
    }
    ares_dns_record_destroy(dup);
    ares_dns_record_destroy(rec);
  }
  ares_library_cleanup();
  return 0;
}
