#include <stdio.h>

volatile int depth;

__attribute__((noinline)) int c(int x)
{
    depth = x;
    return x + 1;
}

__attribute__((noinline)) int b(int x)
{
    return c(x + 1) + 1;
}

__attribute__((noinline)) int a(int x)
{
    return b(x + 1) + 1;
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    int r = a(1);
    printf("result=%d depth=%d\n", r, depth);
    return 3;
}
