#include <stdio.h>
#include <string.h>
void greet(char *name) {
  char buf[32];
  gets(buf);
  strcpy(buf, name);
  printf(name);
  system(buf);
}
