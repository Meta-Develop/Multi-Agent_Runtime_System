#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/stat.h>
#ifdef __linux__
#include <sys/sysmacros.h>
#endif
#include <unistd.h>

// Leave room for the credential name within systemd's 1 MiB limit.
#define MAX_SEED_BYTES 1044480
#define ATTR_SIZE 32
static unsigned char seed[MAX_SEED_BYTES + 1];
static size_t seed_size;

static const char *setting(const char *key, const char *fallback)
{
    const char *value = getenv(key);
    return value && *value ? value : fallback;
}

static void refuse(const char *reason)
{
    fprintf(stderr, "mars-guest-seed: %s\n", reason);
    exit(EXIT_FAILURE);
}

static size_t read_up_to(int fd, unsigned char *buf, size_t limit)
{
    size_t used = 0;
    while (used < limit) {
        ssize_t n = read(fd, buf + used, limit - used);
        if (n == 0)
            break;
        if (n < 0) {
            if (errno == EINTR)
                continue;
            refuse("read failed");
        }
        used += n;
    }
    return used;
}

static bool attribute(const char *root, const char *name, const char *key,
                      char value[ATTR_SIZE])
{
    char path[PATH_MAX];
    int len = snprintf(path, sizeof(path), "%s/%s/%s", root, name, key);
    if (len < 0 || (size_t)len >= sizeof(path))
        refuse("attribute path too long");
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return false;
    size_t n = read_up_to(fd, (unsigned char *)value, ATTR_SIZE);
    close(fd);
    if (n == ATTR_SIZE || memchr(value, '\0', n))
        refuse("invalid sysfs attribute");
    if (n && value[n - 1] == '\n')
        --n;
    value[n] = '\0';
    return true;
}

static bool read_only(const char *root, const char *name)
{
    char ro[ATTR_SIZE];
    return attribute(root, name, "ro", ro) && strcmp(ro, "1") == 0;
}

static void probe(const char *sys_block, const char *name)
{
    char dev_path[PATH_MAX], expected[ATTR_SIZE], actual[ATTR_SIZE];
    int len = snprintf(dev_path, sizeof(dev_path), "%s/%s",
                       setting("MARS_SEED_DEV_ROOT", "/dev"), name);
    if (len < 0 || (size_t)len >= sizeof(dev_path))
        refuse("device path too long");

    struct stat st;
    int fd = open(dev_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0)
        refuse(errno == ELOOP ? "symlinked device refused" : "cannot open device");
    if (fstat(fd, &st) < 0)
        refuse("cannot stat opened device");
    if (strcmp(setting("MARS_SEED_ALLOW_REGULAR_FILES", "0"), "1") == 0) {
        if (!S_ISREG(st.st_mode))
            refuse("fixture is not a regular file");
        // Fixtures can index synthetic device numbers by the opened inode.
        const char *map = getenv("MARS_SEED_TEST_RDEV_MAP");
        if (map) {
            char id[64];
            snprintf(id, sizeof(id), "%llu:%llu", (unsigned long long)st.st_dev,
                     (unsigned long long)st.st_ino);
            if (!attribute(map, id, "dev", actual))
                refuse("unknown fixture inode");
        } else if (!attribute(sys_block, name, "dev", actual)) {
            refuse("missing fixture device number");
        }
    } else {
        if (!S_ISBLK(st.st_mode))
            refuse("opened node is not a block device");
        snprintf(actual, sizeof(actual), "%u:%u", (unsigned)major(st.st_rdev),
                 (unsigned)minor(st.st_rdev));
    }
    if (!attribute(sys_block, name, "dev", expected) ||
        strcmp(actual, expected) != 0 || !actual[0] ||
        strspn(actual, "0123456789:") != strlen(actual))
        refuse("opened device does not match sysfs");
    if (!read_only(sys_block, name) ||
        !read_only(setting("MARS_SEED_SYS_DEV_BLOCK", "/sys/dev/block"), actual))
        refuse("device is not read-only");

    unsigned char magic[8];
    if (read_up_to(fd, magic, sizeof(magic)) == sizeof(magic) &&
        memcmp(magic, "MARSSEED", sizeof(magic)) == 0) {
        if (seed_size) {
            close(fd);
            refuse("multiple seed disks");
        }
        memcpy(seed, magic, sizeof(magic));
        seed_size = sizeof(magic) + read_up_to(fd, seed + sizeof(magic),
                                               sizeof(seed) - sizeof(magic));
    }
    close(fd);
    if (seed_size > MAX_SEED_BYTES)
        refuse("seed disk exceeds 1020 KiB");
}

static void publish(void)
{
    const char *run_dir = setting("MARS_SEED_RUN_DIR", "/run/mars");
    int run_fd = open(run_dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (run_fd < 0)
        refuse("cannot open runtime directory");
    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), "seed.img.partial.%ld", (long)getpid());
    umask(077);
    int tmp_fd = openat(run_fd, tmp_name, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0400);
    if (tmp_fd < 0)
        refuse("cannot create temporary seed");
    size_t written = 0;
    while (written < seed_size) {
        ssize_t n = write(tmp_fd, seed + written, seed_size - written);
        if (n < 0 && errno == EINTR)
            continue;
        if (n <= 0)
            break;
        written += n;
    }
    bool complete = written == seed_size && fsync(tmp_fd) == 0;
    if (close(tmp_fd) < 0 || !complete ||
        renameat(run_fd, tmp_name, run_fd, "seed.img") < 0) {
        unlinkat(run_fd, tmp_name, 0);
        refuse("cannot publish seed");
    }
    close(run_fd);
}

int main(void)
{
    const char *sys_block = setting("MARS_SEED_SYS_BLOCK", "/sys/block");
    DIR *dir = opendir(sys_block);
    if (!dir)
        refuse("cannot open sysfs block directory");
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) {
            if (errno)
                refuse("cannot scan sysfs block directory");
            break;
        }
        const char *name = entry->d_name;
        if (strncmp(name, "vd", 2) || !strcmp(name, "vda") ||
            strchr(name, '/') || strstr(name, ".."))
            continue;
        if (read_only(sys_block, name))
            probe(sys_block, name);
    }
    if (closedir(dir) < 0)
        refuse("cannot close sysfs block directory");
    if (seed_size)
        publish();
    else
        puts("mars-guest-seed: no seed disk attached; guest agent stays inactive");
    return 0;
}
