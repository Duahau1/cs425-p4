#include "lab.h"
#include <getopt.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef TEST
#define main main_exclude
#endif

static void print_usage(FILE *to)
{
  fprintf(to, "Usage: myapp [-s] <capture>\n"
              "  -s         print only the flow summary\n"
              "  <capture>  a pcap file of Ethernet frames\n");
}

/* Read a whole file into a malloc'd buffer. Returns NULL on any failure. */
static uint8_t *slurp(const char *path, size_t *size_out)
{
  FILE *fp = fopen(path, "rb");
  if (fp == NULL)
  {
    return NULL;
  }

  size_t room = 1 << 16;
  size_t used = 0;
  uint8_t *data = malloc(room);
  while (data != NULL)
  {
    if (used == room)
    {
      uint8_t *bigger = realloc(data, room * 2);
      if (bigger == NULL)
      {
        free(data);
        data = NULL;
        break;
      }
      data = bigger;
      room *= 2;
    }
    size_t got = fread(data + used, 1, room - used, fp);
    used += got;
    if (got == 0)
    {
      break;
    }
  }

  bool failed = ferror(fp) != 0;
  fclose(fp);
  if (failed)
  {
    free(data);
    return NULL;
  }
  *size_out = used;
  return data;
}

int main(int argc, char *argv[])
{
  if (argc == 1)
  {
    print_usage(stdout);
    return 0;
  }

  bool summary_only = false;
  int opt;
  while ((opt = getopt(argc, argv, "s")) != -1)
  {
    if (opt != 's')
    {
      print_usage(stderr);
      return 1;
    }
    summary_only = true;
  }
  if (argc - optind != 1)
  {
    print_usage(stderr);
    return 1;
  }

  const char *path = argv[optind];
  size_t size = 0;
  uint8_t *data = slurp(path, &size);
  if (data == NULL)
  {
    fprintf(stderr, "myapp: cannot read %s\n", path);
    return 2;
  }

  int rc = run_report(data, size, summary_only, stdout, stderr);
  free(data);
  return rc;
}
