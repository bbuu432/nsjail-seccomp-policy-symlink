/* Additional fuzzing of legacy parsers, text APIs, URI and name policy helpers.
 * Set FUZZ_OP to force a single operation on raw input bytes; otherwise the
 * low nibble of the first input byte selects the operation. */
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ares_private.h"
#include "ares_inet_net_pton.h"

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size);

static char *dupstr0(const unsigned char *data, size_t len)
{
  char *out;
  if (len > 65535) {
    len = 65535;
  }
  out = (char *)ares_malloc(len + 1);
  if (out == NULL) {
    return NULL;
  }
  if (len) {
    memcpy(out, data, len);
  }
  out[len] = 0;
  return out;
}

static void fuzz_legacy(const unsigned char *data, size_t len)
{
  struct hostent          *host = NULL;
  struct ares_addrttl      info[8];
  struct ares_addr6ttl     info6[8];
  int                      count;
  unsigned char            addrv4[4] = { 1, 2, 3, 4 };
  struct ares_srv_reply   *srv = NULL;
  struct ares_mx_reply    *mx = NULL;
  struct ares_txt_reply   *txt = NULL;
  struct ares_txt_ext     *txtx = NULL;
  struct ares_soa_reply   *soa = NULL;
  struct ares_naptr_reply *naptr = NULL;
  struct ares_caa_reply   *caa = NULL;
  struct ares_uri_reply   *uri = NULL;
  int                      alen = (int)len;

  count = 8;
  memset(info, 0, sizeof(info));
  ares_parse_a_reply(data, alen, &host, info, &count);
  ares_free_hostent(host);

  count = 8;
  memset(info6, 0, sizeof(info6));
  host = NULL;
  ares_parse_aaaa_reply(data, alen, &host, info6, &count);
  ares_free_hostent(host);

  host = NULL;
  ares_parse_ptr_reply(data, alen, addrv4, 4, AF_INET, &host);
  ares_free_hostent(host);

  host = NULL;
  ares_parse_ns_reply(data, alen, &host);
  ares_free_hostent(host);

  ares_parse_srv_reply(data, alen, &srv);
  if (srv) ares_free_data(srv);

  ares_parse_mx_reply(data, alen, &mx);
  if (mx) ares_free_data(mx);

  ares_parse_txt_reply(data, alen, &txt);
  if (txt) ares_free_data(txt);

  ares_parse_txt_reply_ext(data, alen, &txtx);
  if (txtx) ares_free_data(txtx);

  ares_parse_soa_reply(data, alen, &soa);
  if (soa) ares_free_data(soa);

  ares_parse_naptr_reply(data, alen, &naptr);
  if (naptr) ares_free_data(naptr);

  ares_parse_caa_reply(data, alen, &caa);
  if (caa) ares_free_data(caa);

  ares_parse_uri_reply(data, alen, &uri);
  if (uri) ares_free_data(uri);
}

static void fuzz_parse(const unsigned char *data, size_t len, unsigned int flags)
{
  ares_dns_record_t *rec = NULL;
  ares_dns_record_t *dup = NULL;
  unsigned char     *out = NULL;
  size_t             out_len = 0;
  char              *name = NULL;
  long               enclen = 0;
  unsigned char     *str = NULL;
  long               slen = 0;

  if (ares_dns_parse(data, len, flags, &rec) == ARES_SUCCESS) {
    (void)ares_dns_record_duplicate_ex(&dup, rec);
    ares_dns_record_destroy(dup);
    if (ares_dns_write(rec, &out, &out_len) == ARES_SUCCESS) {
      ares_free(out);
    }
    ares_dns_record_destroy(rec);
  }
  rec = NULL;
  if (ares_dns_parse_question(data, len, &rec) == ARES_SUCCESS) {
    ares_dns_record_destroy(rec);
  }
  if (len > 2) {
    if (ares_expand_name(data + 2, data + 2, (int)(len - 2), &name, &enclen) ==
        ARES_SUCCESS) {
      ares_free_string(name);
    }
    if (ares_expand_string(data + 2, data + 2, (int)(len - 2), &str, &slen) ==
        ARES_SUCCESS) {
      ares_free_string(str);
    }
  }
}

static void fuzz_uri(const unsigned char *data, size_t len)
{
  char       *s = dupstr0(data, len);
  ares_uri_t *uri = NULL;
  char       *out = NULL;
  char       *u2 = NULL;
  ares_uri_t *seturi = NULL;

  if (s == NULL) {
    return;
  }
  if (ares_uri_parse(&uri, s) == ARES_SUCCESS) {
    size_t num = 0;
    char **keys;
    const char *scheme = ares_uri_get_scheme(uri);
    const char *host = ares_uri_get_host(uri);
    const char *path = ares_uri_get_path(uri);
    const char *frag = ares_uri_get_fragment(uri);
    const char *username = ares_uri_get_username(uri);
    const char *password = ares_uri_get_password(uri);
    (void)ares_uri_get_port(uri);
    (void)ares_uri_get_query_key(uri, "tcpport");
    keys = ares_uri_get_query_keys(uri, &num);
    if (keys != NULL) {
      ares_free_array(keys, num, ares_free);
    }
    if (ares_uri_write(&out, uri) == ARES_SUCCESS) {
      ares_free_string(out);
      out = NULL;
    }
    /* Exercise the setters with the parsed components */
    seturi = ares_uri_create();
    if (seturi != NULL) {
      (void)ares_uri_set_scheme(seturi, scheme);
      (void)ares_uri_set_host(seturi, host);
      (void)ares_uri_set_path(seturi, path);
      (void)ares_uri_set_fragment(seturi, frag);
      (void)ares_uri_set_username(seturi, username);
      (void)ares_uri_set_password(seturi, password);
      (void)ares_uri_set_port(seturi, ares_uri_get_port(uri));
      (void)ares_uri_set_query_key(seturi, "k", s);
      (void)ares_uri_del_query_key(seturi, "k");
      if (ares_uri_write(&out, seturi) == ARES_SUCCESS) {
        ares_free_string(out);
      }
      ares_uri_destroy(seturi);
    }
    ares_uri_destroy(uri);
  }
  /* Also split on '|' to exercise setters with distinct component strings */
  seturi = ares_uri_create();
  if (seturi != NULL) {
    char *fields[7];
    size_t nf = 0;
    char *p = s;
    fields[nf++] = p;
    while (*p && nf < 7) {
      if (*p == '|') {
        *p = 0;
        fields[nf++] = p + 1;
      }
      p++;
    }
    if (nf > 0) {
      size_t i;
      for (i = 0; i < nf; i++) {
        (void)ares_uri_set_scheme(seturi, fields[i]);
        (void)ares_uri_set_host(seturi, fields[i]);
        (void)ares_uri_set_username(seturi, fields[i]);
        (void)ares_uri_set_password(seturi, fields[i]);
        (void)ares_uri_set_path(seturi, fields[i]);
        (void)ares_uri_set_fragment(seturi, fields[i]);
      }
      (void)ares_uri_set_query_key(seturi, "k", fields[nf - 1]);
      if (ares_uri_write(&out, seturi) == ARES_SUCCESS) {
        ares_free_string(out);
      }
    }
    ares_uri_destroy(seturi);
  }
  (void)u2;
  ares_free(s);
}

static void fuzz_names(const unsigned char *data, size_t len)
{
  char        *s = dupstr0(data, len);
  ares_bool_t  match = ARES_FALSE;
  ares_bool_t  is = ARES_FALSE;
  static const char *const tlds[] = { "onion", "localhost", "com", "" };

  if (s == NULL) {
    return;
  }
  (void)ares_is_onion_domain(s, &is);
  (void)ares_is_localhost(s, &is);
  (void)ares_dns_name_in_tld(s, tlds[len % 4], (len & 1) ? ARES_TRUE : ARES_FALSE,
                             &match);
  {
    ares_dns_record_t *rec = NULL;
    unsigned char     *buf = NULL;
    size_t             buflen = 0;
    if (ares_dns_record_create_query(&rec, s, ARES_CLASS_IN,
                                     ARES_REC_TYPE_A, 0, ARES_FLAG_RD,
                                     (len & 2) ? 1232 : 0) == ARES_SUCCESS) {
      (void)ares_dns_write(rec, &buf, &buflen);
      ares_free(buf);
      ares_dns_record_destroy(rec);
    }
  }
  {
    unsigned char *buf = NULL;
    int            buflen = 0;
    int            maxudp = (len & 2) ? 1232 : 0;
    if (ares_create_query(s, ARES_CLASS_IN, ARES_REC_TYPE_AAAA, 0, 1, &buf,
                          &buflen, maxudp) == ARES_SUCCESS) {
      ares_free(buf);
    }
  }
  ares_free(s);
}

static void fuzz_sortlist(const unsigned char *data, size_t len)
{
  char            *s = dupstr0(data, len);
  struct apattern *sortlist = NULL;
  size_t           nsort = 0;
  char             buf[32];
  struct ares_addr addr;
  size_t           addrlen = 0;

  if (s == NULL) {
    return;
  }
  if (ares_parse_sortlist(&sortlist, &nsort, s) == ARES_SUCCESS) {
    ares_free(sortlist);
  }
  (void)ares_inet_net_pton(AF_INET, s, buf, sizeof(buf));
  (void)ares_inet_net_pton(AF_INET6, s, buf, sizeof(buf));
  (void)ares_dns_pton(s, &addr, &addrlen);
  ares_free(s);
}

static void fuzz_servers(const unsigned char *data, size_t len)
{
  char                   *s = dupstr0(data, len);
  ares_channel_t         *channel = NULL;
  struct ares_addr_node  *s4 = NULL;
  struct ares_addr_port_node *sp = NULL;
  char                   *csv = NULL;

  if (s == NULL) {
    return;
  }
  if (ares_library_init(ARES_LIB_INIT_ALL) != ARES_SUCCESS) {
    ares_free(s);
    return;
  }
  if (ares_init(&channel) == ARES_SUCCESS) {
    (void)ares_set_servers_csv(channel, s);
    csv = ares_get_servers_csv(channel);
    if (csv != NULL) {
      ares_free(csv);
    }
    if (ares_get_servers(channel, &s4) == ARES_SUCCESS) {
      ares_free_data(s4);
    }
    if (ares_get_servers_ports(channel, &sp) == ARES_SUCCESS) {
      ares_free_data(sp);
    }
    (void)ares_set_servers_ports_csv(channel, s);
    ares_destroy(channel);
  }
  ares_library_cleanup();
  ares_free(s);
}

int LLVMFuzzerTestOneInput(const unsigned char *data, unsigned long size)
{
  const char    *env = getenv("FUZZ_OP");
  int            op  = -1;
  const unsigned char *p = data;
  size_t         n   = (size_t)size;

  if (env != NULL && env[0] >= '0' && env[0] <= '9') {
    op = atoi(env);
  }
  if (op < 0) {
    if (data == NULL || size == 0) {
      return 0;
    }
    op = data[0] & 15;
    p  = data + 1;
    n  = (size_t)size - 1;
  }
  if (p == NULL && n != 0) {
    return 0;
  }

  switch (op) {
    case 0:
      fuzz_legacy(p, n);
      break;
    case 1:
      fuzz_parse(p, n, 0);
      break;
    case 2:
      if (n > 0) {
        fuzz_parse(p + 1, n - 1, (unsigned int)(p[0] & 0x3F));
      }
      break;
    case 3:
      fuzz_uri(p, n);
      break;
    case 4:
    case 5:
      fuzz_names(p, n);
      break;
    case 6:
      fuzz_sortlist(p, n);
      break;
    case 7:
      fuzz_servers(p, n);
      break;
    default:
      fuzz_parse(p, n, 0);
      break;
  }
  return 0;
}
