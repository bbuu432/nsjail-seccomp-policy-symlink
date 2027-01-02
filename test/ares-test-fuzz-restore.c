#include "ares_private.h"
#include <stdint.h>
#include <stdlib.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  ares_dns_record_t *rec = NULL;
  const char *orig[] = {"Www.Example.com", "a.b.example.com", "X", "a\\.b.example.com", ""};
  size_t i;

  if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) {
    return 0;
  }
  if (ares_dns_parse(data, size, 0, &rec) == ARES_SUCCESS) {
    for (i = 0; i < sizeof(orig)/sizeof(orig[0]); i++) {
      (void)ares_dns_record_restore_case(rec, orig[i]);
    }
  }
  ares_dns_record_destroy(rec);
  ares_library_cleanup();
  return 0;
}
