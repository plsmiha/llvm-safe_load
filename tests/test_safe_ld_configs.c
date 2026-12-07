struct Node {
    struct Node *next;
    long val;
    long *data;
};

extern void ext(void);
extern long *get_ptr(long *p);
extern long get_index(void);
extern void touch(volatile long *p);
extern long global_val;
extern long global_array[];
extern long *global_ptr;


/* 1. array and index are both arguments = start of induction chain */
long anyof_allof_both_unsafe(struct Node *n, long *array, long index) {
    long x = n->val;            // L1: safe_ld
    long y = array[index];      // L2: safe_ld
    return x + y;
}

/* 2. every block is independent */
long cross_block_merge_no_leak(struct Node *n, long *u, int c) {
    long *p;
    if (c) {
        struct Node *next = n->next;    // L1: safe_ld
        p = &next->val;                 // safe
    } else {
        p = u;                          // unsafe
    }
    long value = *p;            // L2: safe_ld
    return value;
}

/* 3. an address built from arguments, saved on the stack and read back */
long secret_on_stack_not_exempted(long *array, long index) {
    long *volatile slot = &array[index];    // volatile: really goes on the stack
    long *q = slot;             // L1: reads from stack safe_ld/ plain with -const
    long value = *q;            // L2: plain / safe_ld with -const
    return value;
}

/* 4. value returned by a call */
long call_return_value_unsafe(struct Node *n) {
    struct Node *p = n->next;   // L1: safe_ld
    long *addr = &p->val;       // no load, just p + 8
    long *q = get_ptr(addr);
    long value = *q;            // L2: safe_ld
    return value;               // L3: ld ra, 8(sp)  plain with -const
}

/* 5. a safe pointer used after a call. */
long safe_pointer_after_call(struct Node *n) {
    struct Node *p = n->next;   // L1: safe_ld
    ext();
    long value = p->val;        // L2: safe_ld
    return value;
}
 
/* 6. a value returned by a call used as an index. */
long call_return_value_as_index(struct Node *n) {
    long *array = n->data;      // L1: safe_ld
    long index = get_index();
    long value = array[index];  // L2: safe_ld
    return value;
}

/* 7. array and index both come from loads */
long anyof_allof_both_safe(struct Node *n) {
    struct Node *p = n->next;   // L1: safe_ld
    long *array = p->data;      // L2: plain 
    long index = p->val;        // L3: plain 
    long value = array[index];  // L4: plain 
    return value;
}

/* 8. array comes from a load, index is an argument */
long anyof_allof_one_safe_one_unsafe(struct Node *n, long index) {
    long *array = n->data;      // L1: safe_ld
    long value = array[index];  // L2: plain with anyof, safe_ld with allof
    return value;
}

/* 9. s0 as a real frame pointer - has fp */
long x8_as_frame_pointer(int n) {
    volatile long fixed = 42;
    long vla[n];
    long total = 0;
    for (int i = 0; i < n; i++)
        vla[i] = i;
    for (int i = 0; i < n; i++) {
        long value = vla[i];    // L1: safe_ld
        total += value;
    }
    long f = fixed;             // L2: safe_ld/ plain with -const
    return total + f;
}

/* 10. fixed addresses: absolute and global */
long zero_input_immediate(void) {
    volatile long *a = (volatile long *)0x40;
    volatile long *b = (volatile long *)0x12340;
    volatile long *c = (volatile long *)0x7ffff800;
    long x = *a;                // L1: x0 + 64, plain with -const
    long y = *b;                // L2: lui base, plain with -const
    long z = global_val;        // L3: auipc base, plain with -const
    long w = *c;                // L4: lui + addiw, plain with -const
    return x + y + z + w;
}

/* 11. stack at small, medium and large offsets */
long large_stack_offset(void) {
    volatile long buf[1100];
    touch(buf);
    long a = buf[1];            // L1: sp + 8, plain with -const
    long b = buf[290];          // L2: sp + 2320, plain with -const
    long c = buf[1050];         // L3: sp + 8400, lui + add, plain with -const
    return a + b + c;
}

/* 12. pointer chasing in a loop */
long loop_carried_rehardening_cost(struct Node *n, int k) {
    long sum = 0;
    for (int i = 0; i < k; i++) {
        n = n->next;            // L1: safe_ld in every iteration'
        long value = n->val;    // L2: plain with anyof/allof
        sum += value;
    }
    return sum;
}

/* 13. global array, index from an argument */
long global_array_index(long index) {
    return global_array[index]; // L1: safe_ld always: auipc + add of a non-constant index
}

/* 14. pointer read from a global */
long global_pointer_deref(void) {
    return *global_ptr;         // L1: auipc base, safe_ld / plain with -const
                                // L2: plain / safe_ld with -const: address loaded from memory
}
