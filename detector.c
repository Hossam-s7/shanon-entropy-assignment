#include "detector.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#define READ_LIMIT (1024u * 1024u) /* first 1 MiB */

double shannon_entropy(const uint8_t *buf, size_t len)
{
    if (buf == NULL || len == 0)
        return 0.0;

    size_t freq[256] = {0};
    for (size_t i = 0; i < len; i++)
        freq[buf[i]]++;

    double h = 0.0;
    for (int i = 0; i < 256; i++) {
        if (freq[i] == 0)
            continue;
        double p = (double)freq[i] / (double)len;
        h -= p * log2(p);
    }
    return h < 0.0 ? 0.0 : h;
}

int looks_encrypted(const char *path, double threshold)
{
    if (path == NULL)
        return -1;

    /* O_NOFOLLOW: fails on symlinks. O_NONBLOCK: don't hang on FIFOs. */
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;

    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fd);
        return -1;
    }

    uint8_t *buf = malloc(READ_LIMIT);
    if (buf == NULL) {
        close(fd);
        return -1;
    }

    size_t total = 0;
    while (total < READ_LIMIT) {
        ssize_t n = read(fd, buf + total, READ_LIMIT - total);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        total += (size_t)n;
    }
    close(fd);

    if (total == 0) {
        free(buf);
        return 0; /* empty file */
    }

    double h = shannon_entropy(buf, total);
    free(buf);
    return h >= threshold ? 1 : 0;
}

size_t scan_dir(const char *dir, double threshold,
                char **flagged, size_t max)
{
    if (dir == NULL || flagged == NULL || max == 0)
        return 0;

    DIR *d = opendir(dir);
    if (d == NULL)
        return 0;

    size_t count = 0;
    size_t dlen = strlen(dir);
    int need_slash = (dlen > 0 && dir[dlen - 1] != '/');
    struct dirent *e;

    while (count < max && (e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;

        size_t nlen = strlen(e->d_name);
        char *full = malloc(dlen + (size_t)need_slash + nlen + 1);
        if (full == NULL)
            break;

        memcpy(full, dir, dlen);
        if (need_slash)
            full[dlen] = '/';
        memcpy(full + dlen + need_slash, e->d_name, nlen + 1);

        struct stat st;
        if (lstat(full, &st) != 0 || !S_ISREG(st.st_mode)) {
            free(full); /* symlink, folder, or error: skip */
            continue;
        }

        if (looks_encrypted(full, threshold) == 1)
            flagged[count++] = full; /* caller frees */
        else
            free(full);
    }

    closedir(d);
    return count;
}
