#define _GNU_SOURCE
#include <ctype.h>
#include <elf.h>
#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef struct {
    char *name;
    uint64_t addr;
    uint64_t size;
    int is_func;
} Sym;

static Sym *syms;
static size_t nsyms;
static uint64_t load_bias;
static int elf_pie;

static int sym_cmp(const void *a, const void *b)
{
    const Sym *x = a, *y = b;
    return (x->addr > y->addr) - (x->addr < y->addr);
}

static int load_elf(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (!f) {
        perror(path);
        return -1;
    }
    fseek(f, 0, SEEK_END);
    long len = ftell(f);
    fseek(f, 0, SEEK_SET);
    if (len < (long)sizeof(Elf64_Ehdr)) {
        fprintf(stderr, "%s: файл слишком мал для ELF\n", path);
        fclose(f);
        return -1;
    }
    uint8_t *buf = malloc((size_t)len);
    if (!buf || fread(buf, 1, (size_t)len, f) != (size_t)len) {
        fprintf(stderr, "%s: ошибка чтения\n", path);
        free(buf);
        fclose(f);
        return -1;
    }
    fclose(f);

    Elf64_Ehdr *eh = (Elf64_Ehdr *)buf;
    if (memcmp(eh->e_ident, ELFMAG, SELFMAG) != 0 || eh->e_ident[EI_CLASS] != ELFCLASS64 ||
        eh->e_machine != EM_X86_64) {
        fprintf(stderr, "%s: не ELF64 x86-64\n", path);
        free(buf);
        return -1;
    }
    elf_pie = (eh->e_type == ET_DYN);

    if (eh->e_shoff == 0 || eh->e_shentsize != sizeof(Elf64_Shdr) ||
        eh->e_shoff + (uint64_t)eh->e_shnum * sizeof(Elf64_Shdr) > (uint64_t)len) {
        fprintf(stderr, "%s: нет таблицы секций, символов нет\n", path);
        free(buf);
        return 0;
    }
    Elf64_Shdr *sh = (Elf64_Shdr *)(buf + eh->e_shoff);
    for (int i = 0; i < eh->e_shnum; i++) {
        if (sh[i].sh_type != SHT_SYMTAB || sh[i].sh_link >= eh->e_shnum)
            continue;
        Elf64_Shdr *st = &sh[sh[i].sh_link];
        if (sh[i].sh_offset + sh[i].sh_size > (uint64_t)len ||
            st->sh_offset + st->sh_size > (uint64_t)len)
            break;
        Elf64_Sym *es = (Elf64_Sym *)(buf + sh[i].sh_offset);
        const char *strtab = (const char *)(buf + st->sh_offset);
        size_t n = sh[i].sh_size / sizeof(Elf64_Sym);
        syms = calloc(n ? n : 1, sizeof(Sym));
        for (size_t k = 0; k < n; k++) {
            int type = ELF64_ST_TYPE(es[k].st_info);
            if ((type != STT_FUNC && type != STT_OBJECT) || es[k].st_shndx == SHN_UNDEF ||
                es[k].st_name >= st->sh_size)
                continue;
            const char *nm = strtab + es[k].st_name;
            if (!memchr(nm, 0, st->sh_size - es[k].st_name) || !*nm)
                continue;
            syms[nsyms].name = strdup(nm);
            syms[nsyms].addr = es[k].st_value;
            syms[nsyms].size = es[k].st_size;
            syms[nsyms].is_func = (type == STT_FUNC);
            nsyms++;
        }
        qsort(syms, nsyms, sizeof(Sym), sym_cmp);
        break;
    }
    free(buf);
    return 0;
}

static void cmd_symbols(char *filter)
{
    for (size_t i = 0; i < nsyms; i++)
        if (!filter || strstr(syms[i].name, filter))
            printf("0x%016llx  %s  %s\n", (unsigned long long)(syms[i].addr + load_bias),
                   syms[i].is_func ? "FUNC  " : "OBJECT", syms[i].name);
}

static void cmd_help(void)
{
    puts("Команды:\n"
         "  symbols [подстрока]        символы из ELF\n"
         "  quit (q)                   выйти");
}

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Использование: %s <программа>\n", argv[0]);
        return 2;
    }
    if (load_elf(argv[1]) < 0)
        return 1;
    printf("Reading symbols from %s\n", argv[1]);
    int tty = isatty(STDIN_FILENO);
    char line[1024];
    for (;;) {
        if (tty) {
            printf("(dbg) ");
            fflush(stdout);
        }
        if (!fgets(line, sizeof line, stdin))
            break;
        line[strcspn(line, "\r\n")] = 0;
        if (!tty)
            printf("(dbg) %s\n", line);
        char *cmd = strtok(line, " \t");
        char *arg = cmd ? strtok(NULL, " \t") : NULL;
        if (!cmd || cmd[0] == '#')
            continue;
        if (!strcmp(cmd, "quit") || !strcmp(cmd, "q"))
            break;
        else if (!strcmp(cmd, "help") || !strcmp(cmd, "h"))
            cmd_help();
        else if (!strcmp(cmd, "symbols"))
            cmd_symbols(arg);
        else
            printf("Неизвестная команда: %s (help — список команд)\n", cmd);
        fflush(stdout);
    }
    for (size_t i = 0; i < nsyms; i++)
        free(syms[i].name);
    free(syms);
    return 0;
}
