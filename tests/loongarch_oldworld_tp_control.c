#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <ucontext.h>
#include <unistd.h>

extern uint32_t tp_entries[], tp_landing[], tp_break[];
extern uintptr_t tp_invoke(void *entry, uintptr_t base);
asm(".pushsection .text\n.p2align 2\n.globl tp_entries,tp_landing,tp_break,tp_invoke\n"
    "tp_invoke: or $t0,$tp,$zero\nor $tp,$a1,$zero\njirl $zero,$a0,0\n"
    "tp_entries:\n.irp words,0,1,-1,32767,-32768\n.word 0x4c000042 | ((\\words & 0xffff) << 10)\nbreak 0\n.endr\n"
    "tp_break: break 0\ntp_landing: or $a0,$tp,$zero\nor $tp,$t0,$zero\njirl $zero,$ra,0\n.popsection\n");

static __thread volatile sig_atomic_t marker;
static uintptr_t expected_base, real_tp, marker_address;
static volatile sig_atomic_t delivered, valid_frame, real_tls, redirected_tls;

static void observe(int number, siginfo_t *info, void *context)
{
    ucontext_t *frame = context;
    if (number != SIGTRAP || !info || info->si_code != TRAP_BRKPT || info->si_addr != tp_break ||
        !frame || frame->uc_mcontext.__pc != (uintptr_t)tp_break) _exit(3);
    ++delivered;
    valid_frame += frame->uc_mcontext.__gregs[2] == expected_base && frame->uc_mcontext.__gregs[12] == real_tp;
    const uintptr_t live_tp = (uintptr_t)__builtin_thread_pointer();
    const uintptr_t address = (uintptr_t)&marker;
    if (live_tp == real_tp && address == marker_address && marker == 719) ++real_tls;
    if (live_tp == expected_base && live_tp != real_tp &&
        address == expected_base + (marker_address - real_tp)) ++redirected_tls;
    frame->uc_mcontext.__pc = (uintptr_t)tp_landing;
}

static int run_control(void)
{
    const int offsets[] = {0, 4, -4, 131068, -131072};
    marker = 719;
    real_tp = (uintptr_t)__builtin_thread_pointer();
    marker_address = (uintptr_t)&marker;
    struct sigaction action = {0}, previous;
    action.sa_sigaction = observe;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, &previous)) return 1;
    expected_base = real_tp;
    if (tp_invoke(tp_break, expected_base) != real_tp || real_tls != 1 || valid_frame != 1) return 1;
    for (unsigned index = 0; index < sizeof(offsets) / sizeof(offsets[0]); ++index) {
        uint32_t *entry = tp_entries + 2 * index;
        expected_base = (uintptr_t)tp_landing - offsets[index];
        if (tp_invoke(entry, expected_base) != (uintptr_t)(entry + 1) ||
            tp_invoke(tp_break, expected_base) != expected_base || marker != 719) return 1;
    }
    if (sigaction(SIGTRAP, &previous, NULL) || delivered != 6 || valid_frame != 6) return 1;
    printf("TP originals=5 saved_frames=%d genuine_TLS=%d displaced_TLS=%d\n",
           (int)valid_frame, (int)real_tls, (int)redirected_tls);
    fflush(stdout);
    if (real_tls == 6 && !redirected_tls) return 0;
    return real_tls == 1 && redirected_tls == 5 ? 77 : 1;
}

struct thread_record {
    _Atomic uintptr_t tid;
    uintptr_t thread_pointer;
};

static struct thread_record records[2];
static pthread_barrier_t barrier;
static pthread_key_t registration;
static pthread_mutex_t registration_lock = PTHREAD_MUTEX_INITIALIZER;
static _Atomic unsigned releases;

static void release_record(void *value)
{
    struct thread_record *record = value;
    pthread_mutex_lock(&registration_lock);
    if (atomic_load(&record->tid) == (uintptr_t)syscall(SYS_gettid)) {
        atomic_store_explicit(&record->tid, 0, memory_order_release);
        record->thread_pointer = 0;
        ++releases;
    }
    pthread_mutex_unlock(&registration_lock);
}

static struct thread_record *register_current(void)
{
    const uintptr_t tid = syscall(SYS_gettid);
    const uintptr_t tp = (uintptr_t)__builtin_thread_pointer();
    struct thread_record *result = NULL;
    pthread_mutex_lock(&registration_lock);
    for (size_t index = 0; index < sizeof(records) / sizeof(records[0]); ++index) {
        if (atomic_load(&records[index].tid) == tid) {
            result = records[index].thread_pointer == tp ? &records[index] : NULL;
            goto done;
        }
    }
    for (size_t index = 0; index < sizeof(records) / sizeof(records[0]); ++index) {
        if (!atomic_load(&records[index].tid)) {
            if (pthread_setspecific(registration, &records[index])) break;
            records[index].thread_pointer = tp;
            atomic_store_explicit(&records[index].tid, tid, memory_order_release);
            result = &records[index];
            break;
        }
    }
done:
    pthread_mutex_unlock(&registration_lock);
    return result;
}

static void prepare_fork(void) { pthread_mutex_lock(&registration_lock); }
static void parent_fork(void) { pthread_mutex_unlock(&registration_lock); }
static void child_fork(void)
{
    for (size_t index = 0; index < sizeof(records) / sizeof(records[0]); ++index) {
        atomic_store(&records[index].tid, 0);
        records[index].thread_pointer = 0;
    }
    pthread_mutex_unlock(&registration_lock);
}
static __thread const uint32_t *source_entry;
static __thread uintptr_t saved_base;
static __thread volatile sig_atomic_t hits;
extern uintptr_t tp_lookup_invoke(void *entry, uintptr_t base, const struct thread_record *table, size_t count);
extern char tp_lookup_start[], tp_lookup_trap[], tp_lookup_target[];
#define TP_STRING_INNER(value) #value
#define TP_STRING(value) TP_STRING_INNER(value)
asm(".pushsection .text\n.p2align 2\n.globl tp_lookup_start,tp_lookup_trap,tp_lookup_target,tp_lookup_invoke\n"
    "tp_lookup_invoke: or $t0,$tp,$zero\nor $tp,$a1,$zero\njirl $zero,$a0,0\n"
    "tp_lookup_start: addi.d $sp,$sp,-48\nst.d $tp,$sp,0\nst.d $a0,$sp,8\nst.d $a7,$sp,16\n"
    "st.d $t1,$sp,24\nst.d $t2,$sp,32\nor $t1,$a2,$zero\nor $t2,$a3,$zero\n"
    "addi.d $a7,$zero," TP_STRING(SYS_gettid) "\nsyscall 0\n"
    "1: beqz $t2,3f\nld.d $a7,$t1,0\nbeq $a7,$a0,2f\naddi.d $t1,$t1,16\naddi.d $t2,$t2,-1\nb 1b\n"
    "2: dbar 0\nld.d $tp,$t1,8\nld.d $a0,$sp,8\nld.d $a7,$sp,16\nld.d $t1,$sp,24\nld.d $t2,$sp,32\n"
    "tp_lookup_trap: break 0\n"
    "tp_lookup_target: or $a0,$tp,$zero\nor $tp,$t0,$zero\njirl $zero,$ra,0\n"
    "3: addi.d $sp,$sp,48\nor $tp,$t0,$zero\nor $a0,$zero,$zero\njirl $zero,$ra,0\n.popsection\n");
_Static_assert(sizeof(struct thread_record) == 16, "lookup table stride");

static void lookup_handler(int number, siginfo_t *info, void *context)
{
    ucontext_t *frame = context;
    if (number != SIGTRAP || !info || info->si_code != TRAP_BRKPT || info->si_addr != tp_lookup_trap ||
        !frame || frame->uc_mcontext.__pc != (uintptr_t)tp_lookup_trap) _exit(4);
    const uintptr_t live = (uintptr_t)__builtin_thread_pointer();
    if (frame->uc_mcontext.__gregs[12] != live || frame->uc_mcontext.__gregs[2] != live ||
        (marker != 811 && marker != 812)) _exit(5);
    const uintptr_t *spill = (const uintptr_t *)frame->uc_mcontext.__gregs[3];
    if (spill[0] != saved_base || spill[1] != frame->uc_mcontext.__gregs[4] ||
        spill[2] != frame->uc_mcontext.__gregs[11] || spill[3] != frame->uc_mcontext.__gregs[13] ||
        spill[4] != frame->uc_mcontext.__gregs[14]) _exit(6);
    ++hits;
    const uint32_t instruction = *source_entry;
    if ((instruction & 0xfc0003ffu) != 0x4c000042u) _exit(8);
    const int displacement = (int16_t)(instruction >> 10) * 4;
    frame->uc_mcontext.__gregs[2] = (uintptr_t)(source_entry + 1);
    frame->uc_mcontext.__gregs[3] += 48;
    frame->uc_mcontext.__pc = spill[0] + displacement;
}

static void *lookup_worker(void *arg)
{
    size_t index = (size_t)arg;
    const int offsets[] = {0, 4, -4, 131068, -131072};
    struct thread_record *mine = register_current();
    if (!mine || mine != register_current()) _exit(9);
    marker = 811 + index;
    pthread_barrier_wait(&barrier);
    if (records[0].tid == records[1].tid || records[0].thread_pointer == records[1].thread_pointer) return (void *)1;
    for (unsigned offset = 0; offset < sizeof(offsets) / sizeof(offsets[0]); ++offset) {
        uint32_t *entry = tp_entries + 2 * offset;
        source_entry = entry;
        saved_base = (uintptr_t)tp_lookup_target - offsets[offset];
        const uintptr_t link_address = (uintptr_t)(entry + 1);
        if (tp_lookup_invoke(entry, saved_base, records, 2) != link_address ||
            tp_lookup_invoke(tp_lookup_start, saved_base, records, 2) != link_address ||
            marker != (sig_atomic_t)(811 + index)) return (void *)1;
    }
    if (tp_lookup_invoke(tp_lookup_start, saved_base, mine == records ? records + 1 : records, 1) != 0 || hits != 5) _exit(10);
    pthread_barrier_wait(&barrier);
    if (index == 0) {
        pid_t child = fork();
        if (!child) {
            if (atomic_load(&records[0].tid) || atomic_load(&records[1].tid) ||
                tp_lookup_invoke(tp_lookup_start, saved_base, records, 2) != 0) _exit(11);
            _exit(0);
        }
        int status;
        if (child < 0 || waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) _exit(12);
    }
    pthread_barrier_wait(&barrier);
    if (tp_lookup_invoke(tp_lookup_start, saved_base, records, 2) != (uintptr_t)(source_entry + 1)) return (void *)1;
    return NULL;
}

static int run_lookup(void)
{
    struct sigaction action = {0}, previous;
    action.sa_sigaction = lookup_handler;
    action.sa_flags = SA_SIGINFO;
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTRAP, &action, &previous) || pthread_barrier_init(&barrier, NULL, 2) ||
        pthread_key_create(&registration, release_record) || pthread_atfork(prepare_fork, parent_fork, child_fork)) return 1;
    pthread_t workers[2];
    int failed = 0;
    for (unsigned round = 0; round < 4; ++round) {
        for (size_t index = 0; index < 2; ++index)
            if (pthread_create(&workers[index], NULL, lookup_worker, (void *)index)) _exit(7);
        for (size_t index = 0; index < 2; ++index) {
            void *result;
            if (pthread_join(workers[index], &result) || result) failed = 1;
        }
        if (atomic_load(&records[0].tid) || atomic_load(&records[1].tid) || releases != 2 * (round + 1)) return 1;
    }
    if (pthread_key_delete(registration) || pthread_barrier_destroy(&barrier) || sigaction(SIGTRAP, &previous, NULL)) return 1;
    if (!failed) { puts("TP bootstrap: 48 matched traps, 8 thread-exit releases, 4 child resets"); fflush(stdout); }
    return failed;
}

int main(int argc, char **argv)
{
    const int lookup = argc == 2 && !strcmp(argv[1], "--lookup");
    if (argc != 1 && !lookup) return 2;
    pid_t child = fork();
    if (child < 0) return 1;
    if (!child) { alarm(5); _exit(lookup ? run_lookup() : run_control()); }
    int status;
    if (waitpid(child, &status, 0) != child) return 1;
    if (WIFSIGNALED(status)) fprintf(stderr, "TP control received signal %d\n", WTERMSIG(status));
    return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}
