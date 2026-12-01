#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void usage(FILE *to)
{
  fprintf(to, "Usage: myapp [-s] <capture>\n"
              "  -s         print only the flow summary\n"
              "  <capture>  a pcap file of Ethernet frames\n");
}

/* Slurp a whole file into a malloc'd buffer. Returns NULL on any failure. */
static uint8_t *load_file(const char *path, size_t *len_out)
{
  FILE *fp = fopen(path, "rb");
  if (fp == NULL)
  {
    return NULL;
  }

  size_t cap = 1 << 16;
  size_t len = 0;
  uint8_t *buf = malloc(cap);
  while (buf != NULL)
  {
    if (len == cap)
    {
      uint8_t *bigger = realloc(buf, cap * 2);
      if (bigger == NULL)
      {
        free(buf);
        buf = NULL;
        break;
      }
      buf = bigger;
      cap *= 2;
    }
    size_t got = fread(buf + len, 1, cap - len, fp);
    len += got;
    if (got == 0)
    {
      break;
    }
  }

  bool failed = ferror(fp) != 0;
  fclose(fp);
  if (failed)
  {
    free(buf);
    return NULL;
  }
  *len_out = len;
  return buf;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt != 's')
    {
      usage(stderr);
      return 1;
    }
    summary_only = true;
  }
  if (argc - optind != 1)
  {
    usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  size_t len = 0;
  uint8_t *buf = load_file(path, &len);
  if (buf == NULL)
  {
    fprintf(stderr, "myapp: cannot read %s\n", path);
    return 2;
  }

  int rc = report_capture(buf, len, summary_only, stdout, stderr);
  free(buf);
  return rc;
}
