// Only the fields used below need CO-RE relocations.
typedef unsigned long long u64;
typedef unsigned int u32;
#pragma clang attribute push(__attribute__((preserve_access_index)), apply_to = record)
struct path { void *mnt, *dentry; };
struct file { struct path f_path; };
struct mm_struct { struct file *exe_file; };
struct kernfs_node { u64 id; const char *name; struct kernfs_node *parent; };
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
struct observation {
    u64 start, cgroup, exec_id;
    u32 pid;
    char container[80];
    char path[4096];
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
    o->exec_id = t->self_exec_id;
    struct kernfs_node *kn = t->cgroups->dfl_cgrp->kn;
    o->cgroup = kn->id;
    __builtin_memset(o->container, 0, sizeof(o->container));
    // Docker uses <id> under cgroupfs and docker-<id>.scope under systemd.
    for (int i = 0; i < 32; ++i) {
        if (!kn || !kn->parent) {
            o->container[0] = 0;
            break;
        }
        long n = read_str(o->container, sizeof(o->container), kn->name);
        if (n <= 0)
            return 0;
        if (n == 65 || (n == 78 && o->container[0] == 'd'))
            break;
        kn = kn->parent;
    }
    if (!o->container[0])
        __builtin_memset(o->container, 0, sizeof(o->container));
    long len = d_path(&exe->f_path, o->path, sizeof(o->path));
    if (len > 0 && len <= sizeof(o->path)) {
        u32 n = 1 + (((u32)len - 1) & (sizeof(o->path) - 1));
        seq_write(ctx->meta->seq, o, __builtin_offsetof(struct observation, path) + n);
    }
    return 0;
}
char LICENSE[] SEC("license") = "GPL";
