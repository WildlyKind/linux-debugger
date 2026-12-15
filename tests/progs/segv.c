#include <stdio.h>

__attribute__((noinline)) void crash(volatile int *p)
{
    *p = 1;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("before crash\n");
    crash(NULL);
    printf("unreachable\n");
    return 0;
}
