// Only the fields used below need CO-RE relocations.
typedef unsigned long long u64;
typedef unsigned int u32;
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct path { void *mnt, *dentry; };
struct file { struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct kernfs_node {
    u64 id;
    const char *name;
    struct kernfs_node *parent, *__parent;
};
struct cgroup { struct kernfs_node *kn; };
struct css_set { struct cgroup *dfl_cgrp; };
struct task_struct {
    int pid, tgid;
    struct task_struct *group_leader;
    u64 self_exec_id;
    u64 start_boottime;
    struct mm_struct *mm;
    struct css_set *cgroups;
};
#pragma clang attribute pop

struct meta { void *seq; };
struct context { struct meta *meta; struct task_struct *task; };
enum { MAX_DEPTH = 32 };
struct candidate { u64 id; char name[80]; };
struct observation {
    u64 start, cgroup, exec_id;
    u32 pid;
    // Reload each iteration so the verifier need not track every candidate subset.
    volatile u32 count;
    char path[4096];
    struct candidate candidates[MAX_DEPTH];
};
#define SEC(s) __attribute__((section(s), used))
static long (*read_str)(char *, u32, const char *) = (void *)115;
static long (*seq_write)(void *, const void *, u32) = (void *)127;
static long (*d_path)(struct path *, char *, u32) = (void *)147;
static void *(*lookup)(void *, const void *) = (void *)1;
struct {
    int (*type)[6]; // BPF_MAP_TYPE_PERCPU_ARRAY
    int (*max_entries)[1];
    u32 *key;
    struct observation *value;
} scratch SEC(".maps");

SEC("iter/task")
int inventory(struct context *ctx) {
    struct task_struct *t = ctx->task;
    if (!t || t->pid != t->tgid)
        return 0;
    u64 generation = *(volatile u64 *)&t->self_exec_id;
    struct mm_struct *mm = t->mm;
    if (!mm)
        return 0;
    struct file *exe = mm->exe_file;
    if (!exe)
        return 0;
    u32 zero = 0;
    struct observation *o = lookup(&scratch, &zero);
    if (!o)
        return 0;
    o->pid = t->tgid;
    o->start = t->start_boottime;
    o->exec_id = generation;
    struct kernfs_node *kn = t->cgroups->dfl_cgrp->kn;
    o->cgroup = kn->id;
    o->count = 0;
    // CO-RE resolves offsets, but kernfs renamed parent to __parent.
    enum { BPF_FIELD_EXISTS = 2 };
    int renamed = __builtin_preserve_field_info(kn->__parent, BPF_FIELD_EXISTS);
    // Send possible Docker roots to userspace. A child can mimic a container ID.
    for (int i = 0; i < MAX_DEPTH; ++i) {
        struct kernfs_node *parent = renamed ? kn->__parent : kn->parent;
        if (!parent)
            break;
        u32 count = o->count;
        if (count >= MAX_DEPTH)
            return 0;
        struct candidate *c = &o->candidates[count];
        long n = read_str(c->name, sizeof(c->name), kn->name);
        if (n <= 0)
            return 0;
        if (n == 65 || (n == 78 && c->name[0] == 'd')) {
            c->id = kn->id;
            o->count = count + 1;
        }
        kn = parent;
    }
    if (renamed ? kn->__parent : kn->parent)
        return 0;
    u32 count = o->count;
    long len = d_path(&exe->f_path, o->path, sizeof(o->path));
    if (len > 0 && len <= sizeof(o->path) &&
        generation == *(volatile u64 *)&t->self_exec_id) {
        u32 n = 1 + (((u32)len - 1) & (sizeof(o->path) - 1));
        seq_write(ctx->meta->seq, o, __builtin_offsetof(struct observation, path) + n);
        if (count) {
            u32 entries = 1 + ((count - 1) & (MAX_DEPTH - 1));
            seq_write(ctx->meta->seq, o->candidates, entries * sizeof(struct candidate));
        }
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";

// The first actor owns the socket. Sharing or exec permanently invalidates
// attribution until close. Socket storage expires with the socket.
struct actor { u64 start, cgroup, exec_id, pid; };
struct ownership { struct actor owner; u64 shared, token; };
struct {
    int (*type)[24]; // BPF_MAP_TYPE_SK_STORAGE
    int (*map_flags)[1]; // BPF_F_NO_PREALLOC
    int *key;
    struct ownership *value;
} initiators SEC(".maps");
typedef unsigned short u16;
struct sock_common { u16 skc_num; } __attribute__((preserve_access_index));
struct sock {
    struct sock_common __sk_common;
    u16 sk_protocol;
} __attribute__((preserve_access_index));
static struct ownership *(*storage)(void *, struct sock *, const void *, u64) = (void *)107;
static u64 (*current_cgroup)(void) = (void *)80;
static struct task_struct *(*current_task)(void) = (void *)158;

struct sender { struct actor owner; u16 port, proto; };
// xt_bpf sees a socket cookie, not a tracing program's struct sock pointer.
// Eviction loses a match. A new socket cannot inherit a previous cookie.
struct {
    int (*type)[9]; // BPF_MAP_TYPE_LRU_HASH
    int (*max_entries)[65536];
    u64 *key;
    struct sender *value;
} senders SEC(".maps");
static u64 (*cookie)(void *) = (void *)46;
static long (*update)(void *, const void *, const void *, u64) = (void *)2;
static long (*remove_key)(void *, const void *) = (void *)3;

static __attribute__((always_inline)) inline int observe(struct sock *sk) {
    struct task_struct *leader = current_task()->group_leader;
    struct ownership initial = { .owner = {
        .start = leader->start_boottime,
        .cgroup = current_cgroup(),
        .exec_id = leader->self_exec_id,
        .pid = leader->tgid,
    }};
    // A concurrent first send can win creation, so compare with that
    // immutable owner before returning from either send hook.
    struct ownership *state = storage(&initiators, sk, &initial, 1);
    if (!state)
        state = storage(&initiators, sk, 0, 0);
    if (!state || state->shared)
        return 0;
    if (state->owner.start != initial.owner.start ||
        state->owner.cgroup != initial.owner.cgroup ||
        state->owner.exec_id != initial.owner.exec_id ||
        state->owner.pid != initial.owner.pid) {
        state->shared = 1;
        state->token = 0;
        u64 id = cookie(sk);
        remove_key(&senders, &id);
    }
    return 0;
}

SEC("fentry/tcp_v4_connect")
int dial_tcp(struct sock **ctx) { return observe(ctx[0]); }
SEC("fentry/ip4_datagram_connect")
int dial_udp(struct sock **ctx) { return observe(ctx[0]); }
SEC("fentry/udp_sendmsg")
int send_udp(struct sock **ctx) { return observe(ctx[0]); }
SEC("fentry/tcp_sendmsg")
int send_tcp(struct sock **ctx) { return observe(ctx[0]); }

// A token is only an observation. Resolve the current binding on output,
// including retransmits and sends after a configuration change.
struct binding { u64 token, mark; };
struct {
    int (*type)[1]; // BPF_MAP_TYPE_HASH
    int (*max_entries)[65536];
    int (*map_flags)[1]; // BPF_F_NO_PREALLOC
    struct actor *key;
    struct binding *value;
} sources SEC(".maps");

SEC("fentry/__ip_local_out")
int local_output(void **ctx) {
    struct sock *sk = ctx[1];
    if (!sk)
        return 0;
    struct ownership *state = storage(&initiators, sk, 0, 0);
    if (!state || state->shared)
        return 0;
    const struct binding *source = lookup(&sources, &state->owner);
    u64 next = source ? source->token : 0;
    if (state->token != next)
        state->token = next;
    if (source && source->mark) {
        u64 id = cookie(sk);
        const struct sender *old = lookup(&senders, &id);
        u16 port = sk->__sk_common.skc_num;
        if (!old || old->port != port) {
            struct sender sender = { state->owner, port, sk->sk_protocol };
            update(&senders, &id, &sender, 0);
            // A concurrent sender may have invalidated this socket.
            if (*(volatile u64 *)&state->shared)
                remove_key(&senders, &id);
        }
    }
    return 0;
}

struct packet { u32 len, pkt_type, mark; };
SEC("socket")
int source_matches(struct packet *skb) {
    u64 id = cookie(skb);
    const struct actor *owner = lookup(&senders, &id);
    if (!owner)
        return 0;
    const struct binding *source = lookup(&sources, owner);
    return source && source->mark && source->mark == (skb->mark | 0x01000000);
}

static long (*load_bytes)(void *, u32, void *, u32) = (void *)26;
SEC("socket")
int source_known(struct packet *skb) {
    u64 id = cookie(skb);
    const struct sender *sender = lookup(&senders, &id);
    if (!sender)
        return 0;
    // VXLAN may retain the inner socket cookie on the outer UDP packet.
    unsigned char ip[20];
    u16 sport;
    if (load_bytes(skb, 0, ip, sizeof(ip)) || ip[9] != sender->proto ||
        load_bytes(skb, (ip[0] & 15) * 4, &sport, 2) ||
        __builtin_bswap16(sport) != sender->port)
        return 0;
    const struct binding *source = lookup(&sources, &sender->owner);
    return source && source->mark;
}
