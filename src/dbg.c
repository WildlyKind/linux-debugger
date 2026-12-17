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
#include <sys/personality.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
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
static const char *prog_path;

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

static Sym *sym_by_name(const char *name)
{
    for (size_t i = 0; i < nsyms; i++)
        if (strcmp(syms[i].name, name) == 0)
            return &syms[i];
    return NULL;
}

static Sym *sym_by_addr(uint64_t addr)
{
    for (size_t i = 0; i < nsyms; i++) {
        uint64_t a = syms[i].addr + load_bias;
        if (addr >= a && (addr < a + syms[i].size || (syms[i].size == 0 && addr == a)))
            return &syms[i];
    }
    return NULL;
}

static const char *fmt_loc(uint64_t addr, char *buf, size_t n)
{
    Sym *s = sym_by_addr(addr);
    if (!s)
        snprintf(buf, n, "0x%llx", (unsigned long long)addr);
    else if (addr == s->addr + load_bias)
        snprintf(buf, n, "%s", s->name);
    else
        snprintf(buf, n, "%s+0x%llx", s->name, (unsigned long long)(addr - s->addr - load_bias));
    return buf;
}

static pid_t pid;
static int pending_sig;

#define R(n) {#n, offsetof(struct user_regs_struct, n)}
static const struct {
    const char *name;
    size_t off;
} regtab[] = {R(rax), R(rbx), R(rcx), R(rdx), R(rsi), R(rdi), R(rbp), R(rsp),
              R(r8),  R(r9),  R(r10), R(r11), R(r12), R(r13), R(r14), R(r15),
              R(rip), R(eflags), R(cs), R(ss), R(ds), R(es), R(fs), R(gs),
              R(fs_base), R(gs_base), R(orig_rax)};
#define NREGS (sizeof(regtab) / sizeof(regtab[0]))

static int get_regs(struct user_regs_struct *r)
{
    return ptrace(PTRACE_GETREGS, pid, 0, r);
}
static int set_regs(const struct user_regs_struct *r)
{
    return ptrace(PTRACE_SETREGS, pid, 0, r);
}

static int reg_index(const char *name)
{
    for (size_t i = 0; i < NREGS; i++)
        if (strcmp(regtab[i].name, name) == 0)
            return (int)i;
    return -1;
}
static uint64_t *reg_ptr(struct user_regs_struct *r, int idx)
{
    return (uint64_t *)((char *)r + regtab[idx].off);
}

static int read_mem_raw(uint64_t addr, void *buf, size_t n)
{
    uint8_t *out = buf;
    for (size_t i = 0; i < n;) {
        uint64_t a = addr + i, al = a & ~7ULL;
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)al, 0);
        if (errno)
            return -1;
        size_t off = a - al, c = 8 - off;
        if (c > n - i)
            c = n - i;
        memcpy(out + i, (uint8_t *)&w + off, c);
        i += c;
    }
    return 0;
}

static int write_mem_raw(uint64_t addr, const void *buf, size_t n)
{
    const uint8_t *in = buf;
    for (size_t i = 0; i < n;) {
        uint64_t a = addr + i, al = a & ~7ULL;
        errno = 0;
        long w = ptrace(PTRACE_PEEKDATA, pid, (void *)al, 0);
        if (errno)
            return -1;
        size_t off = a - al, c = 8 - off;
        if (c > n - i)
            c = n - i;
        memcpy((uint8_t *)&w + off, in + i, c);
        if (ptrace(PTRACE_POKEDATA, pid, (void *)al, (void *)w) < 0)
            return -1;
        i += c;
    }
    return 0;
}

static int read_u64(uint64_t addr, uint64_t *out)
{
    return read_mem_raw(addr, out, sizeof(*out));
}

#define MAX_BP 64
typedef struct {
    int id;
    int used;
    Sym *sym;
    uint64_t raw;
    uint64_t addr;
    uint8_t orig;
    int inserted;
} Bp;

static Bp bps[MAX_BP];
static int next_bp_id = 1;

static int read_mem_user(uint64_t addr, void *buf, size_t n);

static void frame_layout(uint64_t fn, int *endbr, int *has_frame)
{
    uint8_t b[8] = {0};
    *endbr = *has_frame = 0;
    if (read_mem_user(fn, b, sizeof b) < 0)
        return;
    int o = 0;
    if (b[0] == 0xf3 && b[1] == 0x0f && b[2] == 0x1e && b[3] == 0xfa) {
        *endbr = 4;
        o = 4;
    }
    if (b[o] == 0x55 && b[o + 1] == 0x48 && b[o + 2] == 0x89 && b[o + 3] == 0xe5)
        *has_frame = 1;
}

static void resolve_bp(Bp *b)
{
    if (!b->sym) {
        b->addr = b->raw;
        return;
    }
    uint64_t a = b->sym->addr + load_bias;
    if (b->sym->is_func) {
        int e, f;
        frame_layout(a, &e, &f);
        if (f)
            a += (uint64_t)e + 4;
    }
    b->addr = a;
}

static int bp_insert(Bp *b)
{
    uint8_t cc = 0xCC;
    if (b->inserted)
        return 0;
    if (read_mem_raw(b->addr, &b->orig, 1) < 0 || write_mem_raw(b->addr, &cc, 1) < 0)
        return -1;
    b->inserted = 1;
    return 0;
}

static void bp_remove(Bp *b)
{
    if (b->inserted) {
        write_mem_raw(b->addr, &b->orig, 1);
        b->inserted = 0;
    }
}

static Bp *bp_at(uint64_t addr)
{
    for (int i = 0; i < MAX_BP; i++)
        if (bps[i].used && bps[i].inserted && bps[i].addr == addr)
            return &bps[i];
    return NULL;
}

static int read_mem_user(uint64_t addr, void *buf, size_t n)
{
    if (read_mem_raw(addr, buf, n) < 0)
        return -1;
    for (int i = 0; i < MAX_BP; i++)
        if (bps[i].used && bps[i].inserted && bps[i].addr >= addr && bps[i].addr < addr + n)
            ((uint8_t *)buf)[bps[i].addr - addr] = bps[i].orig;
    return 0;
}

static int write_mem_user(uint64_t addr, const uint8_t *data, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        Bp *b = bp_at(addr + i);
        if (b)
            b->orig = data[i];
        else if (write_mem_raw(addr + i, &data[i], 1) < 0)
            return -1;
    }
    return 0;
}

static int alive(void)
{
    return pid != 0;
}

static uint64_t find_load_base(void)
{
    char path[64], line[PATH_MAX + 128], real[PATH_MAX];
    snprintf(path, sizeof path, "/proc/%d/maps", pid);
    FILE *f = fopen(path, "r");
    if (!f || !realpath(prog_path, real))
        return 0;
    uint64_t base = 0;
    while (fgets(line, sizeof line, f)) {
        unsigned long long start, off;
        char perms[8], file[PATH_MAX] = "";
        if (sscanf(line, "%llx-%*x %7s %llx %*s %*s %4095s", &start, perms, &off, file) >= 3 &&
            off == 0 && strcmp(file, real) == 0) {
            base = start;
            break;
        }
    }
    fclose(f);
    return base;
}

static void mark_dead(void)
{
    pid = 0;
    pending_sig = 0;
    load_bias = 0;
    for (int i = 0; i < MAX_BP; i++)
        bps[i].inserted = 0;
}

static int start_inferior(char **args)
{
    fflush(stdout);
    fflush(stderr);
    pid_t p = fork();
    if (p < 0) {
        perror("fork");
        return -1;
    }
    if (p == 0) {
        ptrace(PTRACE_TRACEME, 0, 0, 0);
        personality(ADDR_NO_RANDOMIZE);
        execv(prog_path, args);
        perror("execv");
        _exit(127);
    }
    int st;
    if (waitpid(p, &st, 0) < 0 || !WIFSTOPPED(st)) {
        fprintf(stderr, "не удалось запустить %s\n", prog_path);
        return -1;
    }
    pid = p;
    ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_EXITKILL);
    load_bias = elf_pie ? find_load_base() : 0;
    return 0;
}

static void kill_inferior(void)
{
    if (!alive())
        return;
    kill(pid, SIGKILL);
    waitpid(pid, NULL, 0);
    mark_dead();
}

static int is_trap(int st)
{
    return WIFSTOPPED(st) && WSTOPSIG(st) == SIGTRAP;
}

static void report_stop(int st, int is_step)
{
    char loc[256];
    if (WIFEXITED(st)) {
        printf("Process exited with code %d\n", WEXITSTATUS(st));
        mark_dead();
        return;
    }
    if (WIFSIGNALED(st)) {
        printf("Process terminated by signal %d (%s)\n", WTERMSIG(st), strsignal(WTERMSIG(st)));
        mark_dead();
        return;
    }
    if (!WIFSTOPPED(st))
        return;
    struct user_regs_struct r;
    get_regs(&r);
    int sig = WSTOPSIG(st);
    if (sig == SIGTRAP) {
        Bp *b = is_step ? NULL : bp_at(r.rip - 1);
        if (b) {
            r.rip -= 1;
            set_regs(&r);
            printf("Breakpoint %d, %s\n", b->id, fmt_loc(r.rip, loc, sizeof loc));
        } else {
            printf("Stopped at %s\n", fmt_loc(r.rip, loc, sizeof loc));
        }
        return;
    }
    pending_sig = sig;
    printf("Program received signal %d (%s) at %s\n", sig, strsignal(sig),
           fmt_loc(r.rip, loc, sizeof loc));
}

static int single_step(void)
{
    struct user_regs_struct r;
    get_regs(&r);
    Bp *b = bp_at(r.rip);
    if (b)
        bp_remove(b);
    ptrace(PTRACE_SINGLESTEP, pid, 0, (void *)(long)pending_sig);
    pending_sig = 0;
    int st = 0;
    waitpid(pid, &st, 0);
    if (b && WIFSTOPPED(st))
        bp_insert(b);
    return st;
}

static void resume(void)
{
    struct user_regs_struct r;
    get_regs(&r);
    if (bp_at(r.rip)) {
        int st = single_step();
        if (!is_trap(st)) {
            report_stop(st, 1);
            return;
        }
    }
    fflush(stdout);
    ptrace(PTRACE_CONT, pid, 0, (void *)(long)pending_sig);
    pending_sig = 0;
    int st = 0;
    waitpid(pid, &st, 0);
    report_stop(st, 0);
}

static int parse_value(const char *s, uint64_t *out)
{
    if (!s || !*s)
        return -1;
    if (s[0] == '$') {
        int idx = reg_index(s + 1);
        struct user_regs_struct r;
        if (idx < 0 || !alive() || get_regs(&r) < 0)
            return -1;
        *out = *reg_ptr(&r, idx);
        return 0;
    }
    if (isdigit((unsigned char)s[0])) {
        char *end;
        errno = 0;
        unsigned long long v = strtoull(s, &end, 0);
        if (*end || errno)
            return -1;
        *out = v;
        return 0;
    }
    Sym *sy = sym_by_name(s);
    if (!sy)
        return -1;
    *out = sy->addr + load_bias;
    return 0;
}

static char **exec_args;

static int need_alive(void)
{
    if (!alive())
        printf("Программа не запущена.\n");
    return alive();
}

static void cmd_break(char *arg)
{
    if (!arg) {
        printf("Использование: break <функция|*адрес>\n");
        return;
    }
    Bp *b = NULL;
    for (int i = 0; i < MAX_BP && !b; i++)
        if (!bps[i].used)
            b = &bps[i];
    if (!b) {
        printf("Слишком много точек останова.\n");
        return;
    }
    memset(b, 0, sizeof *b);
    if (arg[0] == '*') {
        if (parse_value(arg + 1, &b->raw) < 0) {
            printf("Не удалось разобрать адрес: %s\n", arg + 1);
            return;
        }
    } else {
        b->sym = sym_by_name(arg);
        if (!b->sym || !b->sym->is_func) {
            printf("Функция \"%s\" не найдена.\n", arg);
            b->sym = NULL;
            return;
        }
    }
    char loc[256];
    if (alive()) {
        resolve_bp(b);
        Bp *dup = bp_at(b->addr);
        if (dup) {
            printf("Точка останова %d уже стоит по адресу 0x%llx\n", dup->id,
                   (unsigned long long)b->addr);
            return;
        }
    } else {
        for (int i = 0; i < MAX_BP; i++) {
            Bp *o = &bps[i];
            if (o != b && o->used && o->sym == b->sym && (b->sym || o->raw == b->raw)) {
                printf("Точка останова %d уже задана для этого места\n", o->id);
                return;
            }
        }
    }
    b->used = 1;
    b->id = next_bp_id++;
    if (alive()) {
        if (bp_insert(b) < 0) {
            printf("Не удалось записать int3 по адресу 0x%llx\n", (unsigned long long)b->addr);
            b->used = 0;
            return;
        }
        printf("Breakpoint %d at 0x%llx (%s)\n", b->id, (unsigned long long)b->addr,
               fmt_loc(b->addr, loc, sizeof loc));
    } else if (b->sym) {
        printf("Breakpoint %d on %s (будет установлена при запуске)\n", b->id, b->sym->name);
    } else {
        printf("Breakpoint %d at 0x%llx (будет установлена при запуске)\n", b->id,
               (unsigned long long)b->raw);
    }
}

static void cmd_delete(char *arg)
{
    int id = arg ? atoi(arg) : 0;
    for (int i = 0; i < MAX_BP; i++) {
        if (bps[i].used && bps[i].id == id) {
            if (alive())
                bp_remove(&bps[i]);
            bps[i].used = 0;
            printf("Breakpoint %d deleted\n", id);
            return;
        }
    }
    printf("Нет точки останова с номером %s\n", arg ? arg : "?");
}

static void cmd_info_break(void)
{
    int any = 0;
    char loc[256];
    for (int i = 0; i < MAX_BP; i++) {
        if (!bps[i].used)
            continue;
        any = 1;
        if (alive())
            printf("%d  0x%llx  %s\n", bps[i].id, (unsigned long long)bps[i].addr,
                   fmt_loc(bps[i].addr, loc, sizeof loc));
        else if (bps[i].sym)
            printf("%d  <pending>  %s\n", bps[i].id, bps[i].sym->name);
        else
            printf("%d  0x%llx  <pending>\n", bps[i].id, (unsigned long long)bps[i].raw);
    }
    if (!any)
        printf("Точек останова нет.\n");
}

static void cmd_run(void)
{
    if (alive()) {
        printf("Программа уже запущена. Используйте continue или kill.\n");
        return;
    }
    if (start_inferior(exec_args) < 0)
        return;
    for (int i = 0; i < MAX_BP; i++) {
        if (!bps[i].used)
            continue;
        resolve_bp(&bps[i]);
        if (bp_at(bps[i].addr)) {
            printf("Предупреждение: точка %d совпадает с уже установленной\n", bps[i].id);
            continue;
        }
        if (bp_insert(&bps[i]) < 0)
            printf("Предупреждение: не удалось установить точку %d\n", bps[i].id);
    }
    resume();
}

static void cmd_step(char *arg)
{
    if (!need_alive())
        return;
    int n = arg ? atoi(arg) : 1;
    if (n < 1)
        n = 1;
    int st = 0;
    for (int i = 0; i < n; i++) {
        st = single_step();
        if (!is_trap(st))
            break;
    }
    report_stop(st, 1);
}

static void cmd_regs(char *arg)
{
    if (!need_alive())
        return;
    struct user_regs_struct r;
    get_regs(&r);
    if (arg) {
        int idx = reg_index(arg[0] == '$' ? arg + 1 : arg);
        if (idx < 0) {
            printf("Неизвестный регистр: %s\n", arg);
            return;
        }
        uint64_t v = *reg_ptr(&r, idx);
        printf("%s = 0x%llx (%lld)\n", regtab[idx].name, (unsigned long long)v, (long long)v);
        return;
    }
    for (size_t i = 0; i < NREGS; i++) {
        uint64_t v = *reg_ptr(&r, (int)i);
        printf("%-8s 0x%016llx  %lld\n", regtab[i].name, (unsigned long long)v, (long long)v);
    }
}

static void cmd_setreg(char *name, char *val)
{
    if (!need_alive())
        return;
    int idx = name ? reg_index(name[0] == '$' ? name + 1 : name) : -1;
    uint64_t v;
    if (idx < 0 || parse_value(val, &v) < 0) {
        printf("Использование: setreg <регистр> <значение>\n");
        return;
    }
    struct user_regs_struct r;
    get_regs(&r);
    *reg_ptr(&r, idx) = v;
    if (set_regs(&r) < 0)
        perror("PTRACE_SETREGS");
    else
        printf("%s = 0x%llx\n", regtab[idx].name, (unsigned long long)v);
}

static void cmd_x(char *a, char *n_str)
{
    if (!need_alive())
        return;
    uint64_t addr;
    if (parse_value(a, &addr) < 0) {
        printf("Использование: x <адрес|символ|$рег> [байты]\n");
        return;
    }
    size_t n = n_str ? (size_t)strtoul(n_str, NULL, 0) : 16;
    if (n == 0 || n > 4096)
        n = 16;
    uint8_t *buf = malloc(n);
    if (read_mem_user(addr, buf, n) < 0) {
        printf("Не удалось прочитать память по адресу 0x%llx\n", (unsigned long long)addr);
        free(buf);
        return;
    }
    for (size_t i = 0; i < n; i += 16) {
        Sym *s = sym_by_addr(addr + i);
        printf("0x%llx", (unsigned long long)(addr + i));
        if (s) {
            uint64_t off = addr + i - s->addr - load_bias;
            if (off)
                printf(" <%s+0x%llx>", s->name, (unsigned long long)off);
            else
                printf(" <%s>", s->name);
        }
        printf(":");
        for (size_t k = i; k < i + 16 && k < n; k++)
            printf(" %02x", buf[k]);
        printf("\n");
    }
    free(buf);
}

static void cmd_write(char *a, char **toks, int nt)
{
    if (!need_alive())
        return;
    uint64_t addr;
    if (parse_value(a, &addr) < 0 || nt < 1) {
        printf("Использование: write <адрес|символ> <байт> [байт...] (байты в hex)\n");
        return;
    }
    uint8_t data[256];
    int n = 0;
    for (int i = 0; i < nt && n < (int)sizeof data; i++) {
        char *end;
        unsigned long v = strtoul(toks[i], &end, 16);
        if (*end || v > 0xff) {
            printf("Некорректный байт: %s\n", toks[i]);
            return;
        }
        data[n++] = (uint8_t)v;
    }
    if (write_mem_user(addr, data, (size_t)n) < 0)
        printf("Не удалось записать память по адресу 0x%llx\n", (unsigned long long)addr);
    else
        printf("Записано байт: %d\n", n);
}

static void print_frame(int n, uint64_t pc, int use_prev)
{
    char loc[256];
    Sym *s = sym_by_addr(use_prev ? pc - 1 : pc);
    if (s) {
        uint64_t off = pc - s->addr - load_bias;
        if (off)
            snprintf(loc, sizeof loc, "%s+0x%llx", s->name, (unsigned long long)off);
        else
            snprintf(loc, sizeof loc, "%s", s->name);
    } else {
        snprintf(loc, sizeof loc, "??");
    }
    printf("#%-2d 0x%016llx in %s\n", n, (unsigned long long)pc, loc);
}

static void cmd_bt(void)
{
    if (!need_alive())
        return;
    struct user_regs_struct r;
    get_regs(&r);
    print_frame(0, r.rip, 0);
    Sym *cur = sym_by_addr(r.rip);
    uint64_t ret, caller_fp, fp = r.rbp;
    int ok;
    int e = 0, f = 0;
    uint64_t start = cur ? cur->addr + load_bias : 0;
    if (cur)
        frame_layout(start, &e, &f);
    if (cur && f && r.rip <= start + (uint64_t)e) {
        ok = read_u64(r.rsp, &ret) == 0;
        caller_fp = r.rbp;
    } else if (cur && f && r.rip == start + (uint64_t)e + 1) {
        ok = read_u64(r.rsp + 8, &ret) == 0 && read_u64(r.rsp, &caller_fp) == 0;
    } else {
        ok = read_u64(fp + 8, &ret) == 0 && read_u64(fp, &caller_fp) == 0;
    }
    for (int n = 1; ok && cur && strcmp(cur->name, "main") != 0 && n < 64; n++) {
        print_frame(n, ret, 1);
        cur = sym_by_addr(ret - 1);
        fp = caller_fp;
        if (!cur || fp == 0)
            break;
        ok = read_u64(fp + 8, &ret) == 0 && read_u64(fp, &caller_fp) == 0;
    }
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
         "  break <функция|*адрес>     поставить точку останова\n"
         "  info break                 список точек останова\n"
         "  delete <N>                 удалить точку останова\n"
         "  run (r)                    запустить программу\n"
         "  continue (c)               продолжить выполнение\n"
         "  step [N] (s, si)           выполнить N инструкций (по умолчанию 1)\n"
         "  regs [имя]                 показать регистры\n"
         "  setreg <имя> <значение>    изменить регистр\n"
         "  x <адрес|символ|$рег> [N]  показать N байт памяти (по умолчанию 16)\n"
         "  write <адрес> <байты hex>  записать байты в память\n"
         "  bt                         бэктрейс\n"
         "  symbols [подстрока]        символы из ELF\n"
         "  kill                       завершить программу\n"
         "  quit (q)                   выйти");
}

#define MAX_TOK 300

int main(int argc, char **argv)
{
    if (argc < 2) {
        fprintf(stderr, "Использование: %s <программа> [аргументы...]\n", argv[0]);
        return 2;
    }
    static char pathbuf[PATH_MAX];
    if (strchr(argv[1], '/'))
        snprintf(pathbuf, sizeof pathbuf, "%s", argv[1]);
    else
        snprintf(pathbuf, sizeof pathbuf, "./%s", argv[1]);
    prog_path = pathbuf;
    if (load_elf(prog_path) < 0)
        return 1;
    exec_args = calloc((size_t)argc + 1, sizeof(char *));
    exec_args[0] = pathbuf;
    for (int i = 2; i < argc; i++)
        exec_args[i - 1] = argv[i];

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
        char *tok[MAX_TOK];
        int nt = 0;
        for (char *p = strtok(line, " \t"); p && nt < MAX_TOK; p = strtok(NULL, " \t"))
            tok[nt++] = p;
        if (nt == 0 || tok[0][0] == '#')
            continue;
        const char *c = tok[0];
        char *a1 = nt > 1 ? tok[1] : NULL, *a2 = nt > 2 ? tok[2] : NULL;

        if (!strcmp(c, "quit") || !strcmp(c, "q"))
            break;
        else if (!strcmp(c, "help") || !strcmp(c, "h"))
            cmd_help();
        else if (!strcmp(c, "break") || !strcmp(c, "b"))
            cmd_break(a1);
        else if (!strcmp(c, "info") && a1 && !strcmp(a1, "break"))
            cmd_info_break();
        else if (!strcmp(c, "delete") || !strcmp(c, "d"))
            cmd_delete(a1);
        else if (!strcmp(c, "run") || !strcmp(c, "r"))
            cmd_run();
        else if (!strcmp(c, "continue") || !strcmp(c, "c")) {
            if (need_alive())
                resume();
        } else if (!strcmp(c, "step") || !strcmp(c, "s") || !strcmp(c, "si"))
            cmd_step(a1);
        else if (!strcmp(c, "regs") || !strcmp(c, "reg"))
            cmd_regs(a1);
        else if (!strcmp(c, "setreg"))
            cmd_setreg(a1, a2);
        else if (!strcmp(c, "x"))
            cmd_x(a1, a2);
        else if (!strcmp(c, "write"))
            cmd_write(a1, tok + 2, nt > 2 ? nt - 2 : 0);
        else if (!strcmp(c, "bt"))
            cmd_bt();
        else if (!strcmp(c, "symbols"))
            cmd_symbols(a1);
        else if (!strcmp(c, "kill")) {
            if (need_alive()) {
                kill_inferior();
                printf("Process killed\n");
            }
        } else
            printf("Неизвестная команда: %s (help — список команд)\n", c);
        fflush(stdout);
    }
    kill_inferior();
    for (size_t i = 0; i < nsyms; i++)
        free(syms[i].name);
    free(syms);
    free(exec_args);
    return 0;
}