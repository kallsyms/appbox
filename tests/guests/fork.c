// fork() and vfork(): the child gets a copy of memory, the parent carries on with all its threads.
#include <errno.h>
#include <mach/mach.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>

static int exit_status(pid_t pid) {
    int status;
    if (waitpid(pid, &status, 0) != pid) {
        perror("waitpid");
        return -1;
    }
    return WIFEXITED(status) ? WEXITSTATUS(status) : 128 + WTERMSIG(status);
}

// The child sees memory as it was, and its writes stay its own.
static void copy_on_write(void) {
    static int value = 1;
    int report[2];
    pipe(report);
    pid_t parent = getpid();
    pid_t pid = fork();
    if (pid == 0) {
        int saw = value;
        value = 2;
        char line[64];
        int len = snprintf(line, sizeof(line), "%d %d", saw, getppid() == parent);
        write(report[1], line, len);
        _exit(7);
    }
    close(report[1]);
    char line[64] = {0};
    read(report[0], line, sizeof(line) - 1);
    value = 3;
    int status = exit_status(pid);
    printf("child saw value=1, its parent: %s\n", strcmp(line, "1 1") ? line : "yes");
    printf("child exited %d, parent's value=%d\n", status, value);
}

// Memory the parent marks not to be inherited isn't there in the child.
static void uninherited(void) {
    size_t size = 0x8000;
    char *kept = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    char *dropped = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    kept[0] = 'k';
    dropped[0] = 'd';
    minherit(dropped, size, VM_INHERIT_NONE);
    pid_t pid = fork();
    if (pid == 0) {
        // msync fails with ENOMEM on memory that isn't mapped.
        int gone = msync(dropped, size, MS_ASYNC) == -1 && errno == ENOMEM;
        _exit(kept[0] == 'k' && gone ? 0 : 1);
    }
    printf("uninherited memory child exited %d, parent's still there: %s\n", exit_status(pid),
           dropped[0] == 'd' ? "yes" : "no");
}

// A child's own fork, whose exit status reaches the child.
static void grandchild(void) {
    pid_t pid = fork();
    if (pid == 0) {
        pid_t grandchild = fork();
        if (grandchild == 0) {
            _exit(5);
        }
        _exit(exit_status(grandchild) + 1);
    }
    printf("child of a child exited %d\n", exit_status(pid) - 1);
}

static void fork_exec(void) {
    fflush(stdout);
    pid_t pid = fork();
    if (pid == 0) {
        execl("/bin/echo", "echo", "exec from child", NULL);
        _exit(127);
    }
    printf("exec child exited %d\n", exit_status(pid));
}

static void vfork_exit(void) {
    pid_t pid = vfork();
    if (pid == 0) {
        _exit(3);
    }
    printf("vfork child exited %d\n", exit_status(pid));
}

static void many(void) {
    int total = 0;
    for (int i = 0; i < 5; i++) {
        pid_t pid = fork();
        if (pid == 0) {
            _exit(i);
        }
        total += exit_status(pid);
    }
    printf("5 children exited with %d in total\n", total);
}

static atomic_long counter;
static atomic_bool stop;
static int blocked[2];

static void *count(void *arg) {
    (void)arg;
    while (!atomic_load(&stop)) {
        atomic_fetch_add(&counter, 1);
    }
    return NULL;
}

static void *read_blocked(void *arg) {
    (void)arg;
    char c = 0;
    long n = read(blocked[0], &c, 1);
    return (void *)(n == 1 && c == 'x' ? 1L : 0L);
}

// Forking while other threads run (and one is blocked in a syscall): the child has only the
// forking thread, and the parent's carry on.
static void threads(void) {
    pipe(blocked);
    pthread_t counting, reading;
    pthread_create(&counting, NULL, count, NULL);
    pthread_create(&reading, NULL, read_blocked, NULL);
    while (atomic_load(&counter) == 0) {
    }
    usleep(10000);

    pid_t pid = fork();
    if (pid == 0) {
        // Only this thread is left to change it.
        long before = atomic_load(&counter);
        usleep(10000);
        _exit(atomic_load(&counter) == before ? 0 : 1);
    }
    int status = exit_status(pid);
    long after_fork = atomic_load(&counter);
    usleep(10000);
    int counting_on = atomic_load(&counter) > after_fork;
    write(blocked[1], "x", 1);
    void *read_ok;
    pthread_join(reading, &read_ok);
    atomic_store(&stop, 1);
    pthread_join(counting, NULL);
    printf("threaded child exited %d\n", status);
    printf("threads carried on: %s\n", counting_on && read_ok ? "yes" : "no");
}

int main(void) {
    copy_on_write();
    uninherited();
    grandchild();
    fork_exec();
    vfork_exit();
    many();
    threads();
    fflush(stdout);
    return 0;
}
