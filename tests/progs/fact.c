#include <stdio.h>

int counter = 5;

long factorial(int n)
{
    if (n <= 1)
        return 1;
    return n * factorial(n - 1);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("start\n");
    long f = factorial(4);
    counter += 1;
    printf("factorial=%ld counter=%d\n", f, counter);
    return 0;
}
