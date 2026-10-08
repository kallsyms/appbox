// What language runtimes (e.g. JavaScriptCore, in Bun) do that plain programs don't.
#include <libkern/OSCacheControl.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <mach/mach_vm.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>

static uint64_t read_cntvct(void) {
    uint64_t value;
    __asm__ volatile("isb\n mrs %0, cntvct_el0" : "=r"(value));
    return value;
}

static uint64_t read_cntfrq(void) {
    uint64_t value;
    __asm__ volatile("mrs %0, cntfrq_el0" : "=r"(value));
    return value;
}

// Reading the counter directly, rather than through mach_absolute_time.
static void counter(void) {
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    uint64_t before = mach_absolute_time();
    uint64_t now = read_cntvct();
    uint64_t after = mach_absolute_time();
    int in_order = before <= now && now <= after;
    // Ticks per second, per the timebase (ticks * numer / denom = ns).
    int frequency_matches = read_cntfrq() * timebase.numer / timebase.denom == 1000000000;
    printf("counter: %s\n", in_order && frequency_matches ? "ok" : "wrong");
}

// Finding the main thread's stack, e.g. to scan it for GC roots.
static void main_stack(void) {
    char *top = pthread_get_stackaddr_np(pthread_self());
    size_t size = pthread_get_stacksize_np(pthread_self());
    char local;
    printf("main stack: %s\n", &local < top && &local >= top - size ? "ok" : "wrong");
}

static void jit(void) {
    size_t size = 0x4000;
    uint32_t *code =
        mmap(NULL, size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
    if (code == MAP_FAILED) {
        perror("mmap MAP_JIT");
        return;
    }
    pthread_jit_write_protect_np(0);
    code[0] = 0x52800540; // mov w0, #42
    code[1] = 0xd65f03c0; // ret
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(code, size);
    printf("jit: %d\n", ((int (*)(void))code)());
}

// Out-of-line memory in a mach message, which the kernel puts wherever it likes.
static void out_of_line_memory(void) {
    static char buffer[0x8000];
    memset(buffer, 0x5a, sizeof(buffer));
    vm_offset_t copy;
    mach_msg_type_number_t count;
    kern_return_t kr = mach_vm_read(
        mach_task_self(), (mach_vm_address_t)buffer, sizeof(buffer), &copy, &count);
    if (kr != KERN_SUCCESS) {
        printf("mach_vm_read: %d\n", kr);
        return;
    }
    int same = count == sizeof(buffer) && !memcmp((void *)copy, buffer, sizeof(buffer));
    printf("out-of-line memory: %s\n", same ? "ok" : "wrong");
    mach_vm_deallocate(mach_task_self(), copy, count);
}

int main(void) {
    counter();
    main_stack();
    jit();
    out_of_line_memory();
    return 0;
}
