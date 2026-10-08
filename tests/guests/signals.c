// Signals delivered to handlers: their frames, masks, sigreturn, and interrupted syscalls.
#include <errno.h>
#include <pthread.h>
#include <setjmp.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t caught;
static volatile int info_ok;
static volatile int blocked_in_handler;

static void on_usr1(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    caught = sig;
    info_ok = info->si_signo == sig && info->si_pid == getpid();
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    blocked_in_handler = sigismember(&now, sig);
}

static void catch_signal(int sig, void (*handler)(int, siginfo_t *, void *), int flags) {
    struct sigaction sa = {0};
    sa.sa_sigaction = handler;
    sa.sa_flags = SA_SIGINFO | flags;
    sigemptyset(&sa.sa_mask);
    sigaction(sig, &sa, NULL);
}

static void kill_self(void) {
    catch_signal(SIGUSR1, on_usr1, 0);
    double before = 1.5;
    kill(getpid(), SIGUSR1);
    // Delivered before kill returns, with registers (float ones too) as they were.
    printf("kill: caught %d, info %s, blocked in handler %s, registers %s\n", caught,
           info_ok ? "ok" : "wrong", blocked_in_handler ? "yes" : "no",
           before * 2 == 3.0 ? "ok" : "wrong");
}

static volatile sig_atomic_t children;
static void on_chld(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    while (waitpid(-1, NULL, WNOHANG) > 0) {
        children++;
    }
}

// What shells do: block SIGCHLD, start a child, wait for it in sigsuspend.
static void sigsuspend_for_child(void) {
    catch_signal(SIGCHLD, on_chld, SA_RESTART);
    sigset_t block, old;
    sigemptyset(&block);
    sigaddset(&block, SIGCHLD);
    sigprocmask(SIG_BLOCK, &block, &old);
    pid_t pid = fork();
    if (pid == 0) {
        _exit(0);
    }
    sigset_t wait_mask = old;
    sigdelset(&wait_mask, SIGCHLD);
    while (children == 0) {
        sigsuspend(&wait_mask);
    }
    sigset_t after;
    sigprocmask(SIG_SETMASK, &old, &after);
    printf("sigsuspend: reaped %d, SIGCHLD blocked again after: %s\n", (int)children,
           sigismember(&after, SIGCHLD) ? "yes" : "no");
    signal(SIGCHLD, SIG_DFL);
}

static volatile sig_atomic_t alarms;
static void on_alarm(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    alarms++;
}

// A read the alarm interrupts: made again with SA_RESTART, EINTR without.
static void interrupted_read(int flags, const char *name) {
    alarms = 0;
    catch_signal(SIGALRM, on_alarm, flags);
    int fds[2];
    pipe(fds);
    pid_t pid = fork();
    if (pid == 0) {
        usleep(200000);
        write(fds[1], "x", 1);
        _exit(0);
    }
    close(fds[1]);
    struct itimerval timer = {.it_value = {.tv_usec = 20000}};
    setitimer(ITIMER_REAL, &timer, NULL);
    char c = 0;
    ssize_t n = read(fds[0], &c, 1);
    int err = errno;
    waitpid(pid, NULL, 0);
    close(fds[0]);
    printf("%s read: %s, alarms %d\n", name,
           n == 1 && c == 'x' ? "got x" : (n < 0 && err == EINTR ? "EINTR" : "wrong"), (int)alarms);
}

static volatile uintptr_t handler_sp;
static void on_usr2_onstack(int sig) {
    (void)sig;
    int local;
    handler_sp = (uintptr_t)&local;
}

static void alternate_stack(void) {
    static char stack[64 * 1024];
    stack_t ss = {.ss_sp = stack, .ss_size = sizeof(stack)};
    sigaltstack(&ss, NULL);
    struct sigaction sa = {0};
    sa.sa_handler = on_usr2_onstack;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &sa, NULL);
    raise(SIGUSR2);
    uintptr_t base = (uintptr_t)stack;
    printf("alternate stack: %s\n",
           handler_sp >= base && handler_sp < base + sizeof(stack) ? "used" : "not used");
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, NULL);
    signal(SIGUSR2, SIG_DFL);
}

static pthread_t target;
static atomic_int handled_on_target;
static void on_usr2(int sig) {
    (void)sig;
    if (pthread_equal(pthread_self(), target)) {
        atomic_store(&handled_on_target, 1);
    }
}

static void *wait_for_usr2(void *arg) {
    (void)arg;
    sigset_t none;
    sigemptyset(&none);
    while (!atomic_load(&handled_on_target)) {
        sigsuspend(&none);
    }
    return NULL;
}

// pthread_kill reaches the thread it's for (which the main thread, blocking it, isn't).
static void thread_directed(void) {
    signal(SIGUSR2, on_usr2);
    sigset_t block;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR2);
    pthread_sigmask(SIG_BLOCK, &block, NULL);
    sigset_t none;
    sigemptyset(&none);
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_create(&target, &attr, wait_for_usr2, NULL);
    // The new thread inherits the block; it unblocks in sigsuspend.
    usleep(20000);
    pthread_kill(target, SIGUSR2);
    pthread_join(target, NULL);
    pthread_sigmask(SIG_UNBLOCK, &block, NULL);
    printf("pthread_kill: handled on its thread: %s\n",
           atomic_load(&handled_on_target) ? "yes" : "no");
    signal(SIGUSR2, SIG_DFL);
}

// A blocked signal waits until it's unblocked.
static void blocked_until_unblocked(void) {
    caught = 0;
    catch_signal(SIGUSR1, on_usr1, 0);
    sigset_t block, pending;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block, NULL);
    kill(getpid(), SIGUSR1);
    int while_blocked = caught;
    sigpending(&pending);
    int was_pending = sigismember(&pending, SIGUSR1);
    sigprocmask(SIG_UNBLOCK, &block, NULL);
    printf("blocked: caught while blocked %d, pending %s, caught once unblocked %d\n",
           while_blocked, was_pending ? "yes" : "no", (int)caught);
}

static void reset_hand(void) {
    caught = 0;
    catch_signal(SIGUSR1, on_usr1, SA_RESETHAND);
    raise(SIGUSR1);
    struct sigaction now;
    sigaction(SIGUSR1, NULL, &now);
    printf("SA_RESETHAND: caught %d, then default: %s\n", (int)caught,
           now.sa_handler == SIG_DFL ? "yes" : "no");
}

static sigjmp_buf segv_jump;
static volatile uintptr_t segv_addr;
static volatile int segv_code;
static void on_segv(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)uctx;
    segv_addr = (uintptr_t)info->si_addr;
    segv_code = info->si_code;
    siglongjmp(segv_jump, 1);
}

// A fault's signal goes to the guest's handler, which can jump out of it.
static void fault_handler(void) {
    catch_signal(SIGSEGV, on_segv, 0);
    // A page that was there, and isn't any more.
    volatile int *bad = mmap(NULL, 0x4000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    munmap((void *)bad, 0x4000);
    int jumped = sigsetjmp(segv_jump, 1);
    if (!jumped) {
        *bad = 1;
    }
    printf("SIGSEGV: handled %s, at the address %s, code %s\n", jumped ? "yes" : "no",
           segv_addr == (uintptr_t)bad ? "yes" : "no", segv_code == SEGV_ACCERR ? "SEGV_ACCERR" : "other");
    signal(SIGSEGV, SIG_DFL);
}

static volatile int usr2_blocked_in_handler = -1;
static void on_usr1_check_usr2(int sig) {
    (void)sig;
    sigset_t now;
    sigprocmask(SIG_BLOCK, NULL, &now);
    usr2_blocked_in_handler = sigismember(&now, SIGUSR2);
}

// Interrupting sigsuspend, a handler runs with sigsuspend's mask (plus its own), and the mask
// from before comes back after.
static void handler_mask_in_sigsuspend(void) {
    signal(SIGUSR1, on_usr1_check_usr2);
    sigset_t block, old, none;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigaddset(&block, SIGUSR2);
    sigprocmask(SIG_BLOCK, &block, &old);
    kill(getpid(), SIGUSR1);
    sigemptyset(&none);
    sigsuspend(&none);
    sigset_t after;
    sigprocmask(SIG_SETMASK, &old, &after);
    printf("sigsuspend handler: SIGUSR2 blocked in handler %d, after %d\n", usr2_blocked_in_handler,
           sigismember(&after, SIGUSR2));
    signal(SIGUSR1, SIG_DFL);
}

static void on_usr1_plain(int sig) { (void)sig; }

// sigaction reports the flags the kernel keeps, not SA_RESETHAND.
static void sigaction_readback(void) {
    struct sigaction sa = {0}, back;
    sa.sa_handler = on_usr1_plain;
    sa.sa_flags = SA_RESTART | SA_RESETHAND | SA_NODEFER;
    sigaction(SIGUSR1, &sa, NULL);
    sigaction(SIGUSR1, NULL, &back);
    printf("sigaction readback: flags %#x\n", back.sa_flags);
    signal(SIGUSR1, SIG_DFL);
}

static volatile int altstack_eperm, altstack_onstack;
static void on_usr2_altstack_checks(int sig) {
    (void)sig;
    stack_t now, other = {.ss_sp = malloc(65536), .ss_size = 65536};
    sigaltstack(NULL, &now);
    altstack_onstack = (now.ss_flags & SS_ONSTACK) != 0;
    altstack_eperm = sigaltstack(&other, NULL) == -1 && errno == EPERM;
}

static void altstack_rules(void) {
    static char small[1024], stack[64 * 1024];
    stack_t ss = {.ss_sp = small, .ss_size = sizeof(small)};
    int enomem = sigaltstack(&ss, NULL) == -1 && errno == ENOMEM;
    ss.ss_sp = stack;
    ss.ss_size = sizeof(stack);
    sigaltstack(&ss, NULL);
    struct sigaction sa = {0};
    sa.sa_handler = on_usr2_altstack_checks;
    sa.sa_flags = SA_ONSTACK;
    sigaction(SIGUSR2, &sa, NULL);
    raise(SIGUSR2);
    stack_t after;
    sigaltstack(NULL, &after);
    printf("sigaltstack: too small ENOMEM %d, on it in handler %d, change there EPERM %d, off it after %d\n",
           enomem, (int)altstack_onstack, (int)altstack_eperm, (after.ss_flags & SS_ONSTACK) == 0);
    ss.ss_flags = SS_DISABLE;
    sigaltstack(&ss, NULL);
    signal(SIGUSR2, SIG_DFL);
}

static volatile int bad_token_einval = -1;
static void on_usr1_bad_token(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    // UC_FLAVOR, with a token that isn't this frame's.
    long ret = syscall(SYS_sigreturn, uctx, 30, 0x1234);
    bad_token_einval = ret == -1 && errno == EINVAL;
}

static void sigreturn_token(void) {
    catch_signal(SIGUSR1, on_usr1_bad_token, 0);
    raise(SIGUSR1);
    printf("sigreturn with a wrong token: EINVAL %d\n", (int)bad_token_einval);
    signal(SIGUSR1, SIG_DFL);
}

// Ignoring a signal discards it if it's pending.
static void ignore_discards(void) {
    caught = 0;
    catch_signal(SIGUSR1, on_usr1, 0);
    sigset_t block, pending;
    sigemptyset(&block);
    sigaddset(&block, SIGUSR1);
    sigprocmask(SIG_BLOCK, &block, NULL);
    kill(getpid(), SIGUSR1);
    signal(SIGUSR1, SIG_IGN);
    sigpending(&pending);
    int still = sigismember(&pending, SIGUSR1);
    catch_signal(SIGUSR1, on_usr1, 0);
    sigprocmask(SIG_UNBLOCK, &block, NULL);
    printf("SIG_IGN: pending after %d, caught after unblocking %d\n", still, (int)caught);
    signal(SIGUSR1, SIG_DFL);
}

int main(void) {
    kill_self();
    sigsuspend_for_child();
    interrupted_read(SA_RESTART, "SA_RESTART");
    interrupted_read(0, "plain");
    alternate_stack();
    thread_directed();
    blocked_until_unblocked();
    reset_hand();
    fault_handler();
    handler_mask_in_sigsuspend();
    sigaction_readback();
    altstack_rules();
    sigreturn_token();
    ignore_discards();
    fflush(stdout);
    return 0;
}
