#define _GNU_SOURCE

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/epoll.h>
#include <sys/inotify.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#define MAX_EVENTS 256
#define REQUEST_CAP 8192
#define TARGET_CAP 4096
#define CACHE_CAP (256U * 1024U * 1024U)
#define CACHE_BUCKETS 65536
#define WATCH_BUCKETS 4096
#define INOTIFY_EVENT_CAP 16384

typedef struct cache_watch {
    struct cache_watch *next;
    int descriptor;
    size_t references;
} cache_watch_t;

typedef struct cache_entry {
    struct cache_entry *newer;
    struct cache_entry *older;
    struct cache_entry *hash_next;
    char *path;
    unsigned char *data;
    char content_type[64];
    size_t allocation_size;
    size_t file_size;
    size_t hash;
    size_t references;
    bool cached;
    cache_watch_t *file_watch;
    cache_watch_t *directory_watch;
} cache_entry_t;

typedef struct {
    int fd;
    int file_fd;
    char request[REQUEST_CAP + 1];
    size_t request_len;
    char header[512];
    size_t header_len;
    size_t header_sent;
    const char *body;
    size_t body_len;
    size_t body_sent;
    off_t file_offset;
    off_t file_size;
    cache_entry_t *cached_file;
    bool head_only;
} client_t;

static volatile sig_atomic_t stopping;
static cache_entry_t *cache_newest;
static cache_entry_t *cache_oldest;
static cache_entry_t *cache_buckets[CACHE_BUCKETS];
static cache_watch_t *watch_buckets[WATCH_BUCKETS];
static size_t cache_used;
static int inotify_fd = -1;

static const char *content_type(const char *path);

static void stop_server(int signal_number) {
    (void)signal_number;
    stopping = 1;
}

static size_t watch_bucket(int descriptor) {
    return (unsigned int)descriptor % WATCH_BUCKETS;
}

static cache_watch_t *find_watch(int descriptor) {
    for (cache_watch_t *watch = watch_buckets[watch_bucket(descriptor)]; watch;
         watch = watch->next) {
        if (watch->descriptor == descriptor)
            return watch;
    }
    return NULL;
}

static void release_watch(cache_watch_t *watch) {
    if (!watch || --watch->references != 0)
        return;
    cache_watch_t **cursor = &watch_buckets[watch_bucket(watch->descriptor)];
    while (*cursor && *cursor != watch)
        cursor = &(*cursor)->next;
    if (*cursor)
        *cursor = watch->next;
    inotify_rm_watch(inotify_fd, watch->descriptor);
    free(watch);
}

static cache_watch_t *add_watch_for_fd(int fd) {
    char proc_path[64];
    int written = snprintf(proc_path, sizeof(proc_path), "/proc/self/fd/%d", fd);
    if (written <= 0 || (size_t)written >= sizeof(proc_path))
        return NULL;
    uint32_t mask = IN_MODIFY | IN_ATTRIB | IN_CLOSE_WRITE | IN_DELETE_SELF |
                    IN_MOVE_SELF | IN_CREATE | IN_DELETE | IN_MOVED_FROM |
                    IN_MOVED_TO;
    int descriptor = inotify_add_watch(inotify_fd, proc_path, mask);
    if (descriptor < 0)
        return NULL;
    cache_watch_t *watch = find_watch(descriptor);
    if (watch) {
        watch->references++;
        return watch;
    }
    watch = calloc(1, sizeof(*watch));
    if (!watch) {
        inotify_rm_watch(inotify_fd, descriptor);
        return NULL;
    }
    watch->descriptor = descriptor;
    watch->references = 1;
    size_t bucket = watch_bucket(descriptor);
    watch->next = watch_buckets[bucket];
    watch_buckets[bucket] = watch;
    return watch;
}

static void free_cache_entry(cache_entry_t *entry) {
    cache_used -= entry->allocation_size;
    release_watch(entry->file_watch);
    release_watch(entry->directory_watch);
    free(entry->data);
    free(entry->path);
    free(entry);
}

static void unlink_cache_lru(cache_entry_t *entry) {
    if (entry->newer)
        entry->newer->older = entry->older;
    else
        cache_newest = entry->older;
    if (entry->older)
        entry->older->newer = entry->newer;
    else
        cache_oldest = entry->newer;
    entry->newer = NULL;
    entry->older = NULL;
}

static void remove_cache_entry(cache_entry_t *entry) {
    unlink_cache_lru(entry);
    cache_entry_t **bucket_entry = &cache_buckets[entry->hash % CACHE_BUCKETS];
    while (*bucket_entry && *bucket_entry != entry)
        bucket_entry = &(*bucket_entry)->hash_next;
    if (*bucket_entry)
        *bucket_entry = entry->hash_next;
    entry->hash_next = NULL;
    entry->cached = false;
    release_watch(entry->file_watch);
    release_watch(entry->directory_watch);
    entry->file_watch = NULL;
    entry->directory_watch = NULL;
}

static void release_cache_entry(cache_entry_t *entry) {
    if (entry && --entry->references == 0 && !entry->cached)
        free_cache_entry(entry);
}

static void touch_cache_entry(cache_entry_t *entry) {
    if (entry == cache_newest)
        return;
    unlink_cache_lru(entry);
    entry->older = cache_newest;
    if (cache_newest)
        cache_newest->newer = entry;
    else
        cache_oldest = entry;
    cache_newest = entry;
}

static size_t cache_path_hash(const char *path) {
    size_t hash = (size_t)5381;
    for (const unsigned char *cursor = (const unsigned char *)path; *cursor;
         cursor++)
        hash = ((hash << 5) + hash) ^ *cursor;
    return hash;
}

static cache_entry_t *find_cached_file(const char *path) {
    size_t hash = cache_path_hash(path);
    cache_entry_t *entry = cache_buckets[hash % CACHE_BUCKETS];
    while (entry) {
        cache_entry_t *next = entry->hash_next;
        if (entry->hash != hash || strcmp(entry->path, path) != 0) {
            entry = next;
            continue;
        }
        entry->references++;
        touch_cache_entry(entry);
        return entry;
    }
    return NULL;
}

static void invalidate_watch(cache_watch_t *watch) {
    if (!watch)
        return;
    watch->references++;
    cache_entry_t *entry = cache_newest;
    while (entry) {
        cache_entry_t *next = entry->older;
        if (entry->file_watch == watch || entry->directory_watch == watch) {
            remove_cache_entry(entry);
            if (entry->references == 0)
                free_cache_entry(entry);
        }
        entry = next;
    }
    release_watch(watch);
}

static void invalidate_all_cached_files(void) {
    cache_entry_t *entry = cache_newest;
    while (entry) {
        cache_entry_t *next = entry->older;
        remove_cache_entry(entry);
        if (entry->references == 0)
            free_cache_entry(entry);
        entry = next;
    }
}

static void process_inotify_events(void) {
    union {
        struct inotify_event alignment;
        char bytes[INOTIFY_EVENT_CAP];
    } buffer;
    for (;;) {
        ssize_t bytes = read(inotify_fd, buffer.bytes, sizeof(buffer.bytes));
        if (bytes < 0) {
            if (errno == EINTR)
                continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                return;
            perror("read inotify");
            stopping = 1;
            return;
        }
        if (bytes == 0)
            return;
        size_t offset = 0;
        while (offset + sizeof(struct inotify_event) <= (size_t)bytes) {
            struct inotify_event *event =
                (struct inotify_event *)(void *)(buffer.bytes + offset);
            if (event->mask & IN_Q_OVERFLOW) {
                invalidate_all_cached_files();
            } else {
                invalidate_watch(find_watch(event->wd));
            }
            offset += sizeof(*event) + event->len;
        }
    }
}

static void evict_cache_entries(size_t required) {
    while (cache_used > CACHE_CAP - required) {
        cache_entry_t *entry = cache_oldest;
        while (entry && entry->references != 0)
            entry = entry->newer;
        if (!entry)
            return;
        remove_cache_entry(entry);
        free_cache_entry(entry);
    }
}

static cache_entry_t *load_cached_file(const char *path, const char *mime_path,
                                       int file_fd, int directory_fd,
                                       const struct stat *info) {
    if (info->st_size < 0 || (uintmax_t)info->st_size > CACHE_CAP)
        return NULL;
    size_t file_size = (size_t)info->st_size;
    size_t data_allocation = file_size ? file_size : 1;
    size_t path_size = strlen(path) + 1;
    if (path_size > SIZE_MAX - sizeof(cache_entry_t) ||
        data_allocation > SIZE_MAX - sizeof(cache_entry_t) - path_size)
        return NULL;
    size_t allocation_size = sizeof(cache_entry_t) + path_size + data_allocation;
    if (allocation_size > CACHE_CAP)
        return NULL;
    evict_cache_entries(allocation_size);
    if (cache_used > CACHE_CAP - allocation_size)
        return NULL;

    cache_entry_t *entry = calloc(1, sizeof(*entry));
    if (!entry)
        return NULL;
    entry->path = malloc(path_size);
    entry->data = malloc(data_allocation);
    if (!entry->path || !entry->data) {
        free(entry->path);
        free(entry->data);
        free(entry);
        return NULL;
    }
    memcpy(entry->path, path, path_size);
    entry->file_watch = add_watch_for_fd(file_fd);
    entry->directory_watch = add_watch_for_fd(directory_fd);
    if (!entry->file_watch || !entry->directory_watch) {
        release_watch(entry->file_watch);
        release_watch(entry->directory_watch);
        free(entry->path);
        free(entry->data);
        free(entry);
        return NULL;
    }

    struct stat before_read;
    if (fstat(file_fd, &before_read) < 0 ||
        before_read.st_dev != info->st_dev ||
        before_read.st_ino != info->st_ino ||
        before_read.st_size != info->st_size ||
        before_read.st_mtim.tv_sec != info->st_mtim.tv_sec ||
        before_read.st_mtim.tv_nsec != info->st_mtim.tv_nsec ||
        before_read.st_ctim.tv_sec != info->st_ctim.tv_sec ||
        before_read.st_ctim.tv_nsec != info->st_ctim.tv_nsec) {
        release_watch(entry->file_watch);
        release_watch(entry->directory_watch);
        free(entry->path);
        free(entry->data);
        free(entry);
        return NULL;
    }
    size_t received = 0;
    while (received < file_size) {
        ssize_t count = pread(file_fd, entry->data + received,
                              file_size - received, (off_t)received);
        if (count > 0) {
            received += (size_t)count;
            continue;
        }
        if (count < 0 && errno == EINTR)
            continue;
        release_watch(entry->file_watch);
        release_watch(entry->directory_watch);
        free(entry->data);
        free(entry->path);
        free(entry);
        return NULL;
    }

    struct stat after_read;
    if (fstat(file_fd, &after_read) < 0 ||
        after_read.st_dev != info->st_dev ||
        after_read.st_ino != info->st_ino ||
        after_read.st_size != info->st_size ||
        after_read.st_mtim.tv_sec != info->st_mtim.tv_sec ||
        after_read.st_mtim.tv_nsec != info->st_mtim.tv_nsec ||
        after_read.st_ctim.tv_sec != info->st_ctim.tv_sec ||
        after_read.st_ctim.tv_nsec != info->st_ctim.tv_nsec) {
        release_watch(entry->file_watch);
        release_watch(entry->directory_watch);
        free(entry->data);
        free(entry->path);
        free(entry);
        return NULL;
    }

    entry->allocation_size = allocation_size;
    entry->file_size = file_size;
    entry->hash = cache_path_hash(path);
    entry->references = 1;
    int type_written = snprintf(entry->content_type, sizeof(entry->content_type),
                                "%s", content_type(mime_path));
    if (type_written <= 0 ||
        (size_t)type_written >= sizeof(entry->content_type)) {
        release_watch(entry->file_watch);
        release_watch(entry->directory_watch);
        free(entry->data);
        free(entry->path);
        free(entry);
        return NULL;
    }
    entry->cached = true;
    cache_used += allocation_size;
    entry->older = cache_newest;
    if (cache_newest)
        cache_newest->newer = entry;
    else
        cache_oldest = entry;
    cache_newest = entry;
    size_t bucket = entry->hash % CACHE_BUCKETS;
    entry->hash_next = cache_buckets[bucket];
    cache_buckets[bucket] = entry;
    return entry;
}

static void close_client(int epoll_fd, client_t *client) {
    epoll_ctl(epoll_fd, EPOLL_CTL_DEL, client->fd, NULL);
    close(client->fd);
    if (client->file_fd >= 0)
        close(client->file_fd);
    if (client->cached_file)
        release_cache_entry(client->cached_file);
    free(client);
}

static int set_write_event(int epoll_fd, client_t *client) {
    struct epoll_event event = {
        .events = EPOLLOUT,
        .data.ptr = client,
    };
    return epoll_ctl(epoll_fd, EPOLL_CTL_MOD, client->fd, &event);
}

static void set_error_response(client_t *client, int status,
                               const char *reason, const char *body) {
    client->body = body;
    client->body_len = strlen(body);
    client->file_size = 0;
    client->file_offset = 0;
    int written = snprintf(client->header, sizeof(client->header),
                           "HTTP/1.1 %d %s\r\n"
                           "Content-Length: %zu\r\n"
                           "Content-Type: text/plain; charset=utf-8\r\n"
                           "Connection: close\r\n"
                           "Server: staticd\r\n\r\n",
                           status, reason, client->body_len);
    client->header_len = written > 0 && (size_t)written < sizeof(client->header)
                             ? (size_t)written
                             : 0;
}

static int open_index(int dir_fd) {
    int fd = openat(dir_fd, "index.html",
                    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
    if (fd < 0)
        return -1;
    struct stat info;
    if (fstat(fd, &info) < 0 || !S_ISREG(info.st_mode)) {
        close(fd);
        errno = ENOENT;
        return -1;
    }
    return fd;
}

static bool set_index_cache_path(const char *path, char *mime_path,
                                 size_t capacity) {
    size_t path_len = strlen(path);
    const char *separator = path_len > 0 && path[path_len - 1] == '/' ? "" : "/";
    int written = snprintf(mime_path, capacity, "%s%sindex.html", path,
                           separator);
    return written > 0 && (size_t)written < capacity;
}

static int open_static_file(int root_fd, const char *path, char *mime_path,
                            size_t mime_path_capacity, int *parent_fd) {
    int dir_fd = dup(root_fd);
    if (dir_fd < 0)
        return -1;
    const char *cursor = path;
    size_t path_len = strlen(path);
    bool trailing_slash = path_len > 0 && path[path_len - 1] == '/';

    while (*cursor == '/')
        cursor++;

    if (*cursor == '\0') {
        int fd = open_index(dir_fd);
        if (fd >= 0 && !set_index_cache_path("/", mime_path,
                                              mime_path_capacity)) {
            close(fd);
            close(dir_fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        if (fd >= 0)
            *parent_fd = dir_fd;
        else
            close(dir_fd);
        return fd;
    }

    for (;;) {
        const char *slash = strchr(cursor, '/');
        size_t component_len = slash ? (size_t)(slash - cursor) : strlen(cursor);
        if (component_len == 0) {
            cursor++;
            continue;
        }

        char component[NAME_MAX + 1];
        if (component_len > NAME_MAX) {
            close(dir_fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(component, cursor, component_len);
        component[component_len] = '\0';
        if (strcmp(component, ".") == 0 || strcmp(component, "..") == 0) {
            close(dir_fd);
            errno = EACCES;
            return -1;
        }

        const char *next = slash ? slash + 1 : cursor + component_len;
        while (*next == '/')
            next++;
        bool final_component = *next == '\0';
        int flags = O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK;
        if (!final_component)
            flags |= O_DIRECTORY;
        int fd = openat(dir_fd, component, flags);
        if (fd < 0) {
            close(dir_fd);
            return -1;
        }

        if (!final_component) {
            close(dir_fd);
            dir_fd = fd;
            cursor = next;
            continue;
        }

        struct stat info;
        if (fstat(fd, &info) < 0) {
            close(fd);
            close(dir_fd);
            return -1;
        }
        if (S_ISDIR(info.st_mode)) {
            int index_fd = open_index(fd);
            if (index_fd >= 0 &&
                !set_index_cache_path(path, mime_path, mime_path_capacity)) {
                close(index_fd);
                close(fd);
                close(dir_fd);
                errno = ENAMETOOLONG;
                return -1;
            }
            close(dir_fd);
            if (index_fd >= 0)
                *parent_fd = fd;
            else
                close(fd);
            return index_fd;
        }
        if (!S_ISREG(info.st_mode) || trailing_slash) {
            close(fd);
            close(dir_fd);
            errno = EACCES;
            return -1;
        }
        size_t path_size = strlen(path) + 1;
        if (path_size > mime_path_capacity) {
            close(fd);
            close(dir_fd);
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(mime_path, path, path_size);
        *parent_fd = dir_fd;
        return fd;
    }
}

static int hex_value(char ch) {
    if (ch >= '0' && ch <= '9')
        return ch - '0';
    ch = (char)tolower((unsigned char)ch);
    if (ch >= 'a' && ch <= 'f')
        return ch - 'a' + 10;
    return -1;
}

static bool decode_target(const char *target, char *path, size_t capacity) {
    if (target[0] != '/')
        return false;
    size_t out = 0;
    for (size_t i = 0; target[i] != '\0' && target[i] != '?'; i++) {
        unsigned char value = (unsigned char)target[i];
        if (value == '%') {
            int high = hex_value(target[i + 1]);
            int low = target[i + 1] ? hex_value(target[i + 2]) : -1;
            if (high < 0 || low < 0)
                return false;
            value = (unsigned char)((high << 4) | low);
            i += 2;
        }
        if (value == '\0' || value == '\\' || value < 0x20 || value == 0x7f)
            return false;
        if (out + 1 >= capacity)
            return false;
        path[out++] = (char)value;
    }
    path[out] = '\0';
    return true;
}

static const char *content_type(const char *path) {
    const char *extension = strrchr(path, '.');
    if (!extension)
        return "application/octet-stream";
    extension++;
    if (strcasecmp(extension, "html") == 0 || strcasecmp(extension, "htm") == 0)
        return "text/html; charset=utf-8";
    if (strcasecmp(extension, "css") == 0)
        return "text/css; charset=utf-8";
    if (strcasecmp(extension, "js") == 0 || strcasecmp(extension, "mjs") == 0)
        return "text/javascript; charset=utf-8";
    if (strcasecmp(extension, "json") == 0)
        return "application/json";
    if (strcasecmp(extension, "svg") == 0)
        return "image/svg+xml";
    if (strcasecmp(extension, "png") == 0)
        return "image/png";
    if (strcasecmp(extension, "jpg") == 0 || strcasecmp(extension, "jpeg") == 0)
        return "image/jpeg";
    if (strcasecmp(extension, "gif") == 0)
        return "image/gif";
    if (strcasecmp(extension, "webp") == 0)
        return "image/webp";
    if (strcasecmp(extension, "ico") == 0)
        return "image/x-icon";
    if (strcasecmp(extension, "txt") == 0)
        return "text/plain; charset=utf-8";
    if (strcasecmp(extension, "wasm") == 0)
        return "application/wasm";
    if (strcasecmp(extension, "pdf") == 0)
        return "application/pdf";
    if (strcasecmp(extension, "woff") == 0)
        return "font/woff";
    if (strcasecmp(extension, "woff2") == 0)
        return "font/woff2";
    return "application/octet-stream";
}

static bool prepare_response(client_t *client, int root_fd) {
    char *end_headers = strstr(client->request, "\r\n\r\n");
    if (!end_headers) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    char *line_end = strstr(client->request, "\r\n");
    if (!line_end) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    *line_end = '\0';
    char *first_space = strchr(client->request, ' ');
    if (!first_space) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    *first_space++ = '\0';
    char *second_space = strchr(first_space, ' ');
    if (!second_space) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    *second_space++ = '\0';
    if (strchr(second_space, ' ') != NULL ||
        (strcmp(second_space, "HTTP/1.0") != 0 &&
         strcmp(second_space, "HTTP/1.1") != 0)) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    if (strcmp(client->request, "GET") != 0 &&
        strcmp(client->request, "HEAD") != 0) {
        set_error_response(client, 405, "Method Not Allowed",
                           "Method Not Allowed\n");
        return true;
    }
    client->head_only = strcmp(client->request, "HEAD") == 0;

    char path[TARGET_CAP];
    if (!decode_target(first_space, path, sizeof(path))) {
        set_error_response(client, 400, "Bad Request", "Bad Request\n");
        return true;
    }
    process_inotify_events();
    client->cached_file = find_cached_file(path);
    const char *type;
    if (client->cached_file) {
        client->file_size = (off_t)client->cached_file->file_size;
        type = client->cached_file->content_type;
    } else {
        char mime_path[TARGET_CAP + sizeof("/index.html")];
        int parent_fd = -1;
        int file_fd = open_static_file(root_fd, path, mime_path,
                                       sizeof(mime_path), &parent_fd);
        if (file_fd < 0) {
            set_error_response(client, 404, "Not Found", "Not Found\n");
            return true;
        }
        struct stat info;
        if (fstat(file_fd, &info) < 0 || info.st_size < 0) {
            close(file_fd);
            close(parent_fd);
            set_error_response(client, 404, "Not Found", "Not Found\n");
            return true;
        }
        client->file_fd = file_fd;
        client->file_size = info.st_size;
        type = content_type(mime_path);
        client->cached_file =
            load_cached_file(path, mime_path, file_fd, parent_fd, &info);
        close(parent_fd);
        if (client->cached_file) {
            close(client->file_fd);
            client->file_fd = -1;
            type = client->cached_file->content_type;
        }
    }
    int written = snprintf(client->header, sizeof(client->header),
                           "HTTP/1.1 200 OK\r\n"
                           "Content-Length: %lld\r\n"
                           "Content-Type: %s\r\n"
                           "Connection: close\r\n"
                           "Server: staticd\r\n\r\n",
                           (long long)client->file_size, type);
    if (written <= 0 || (size_t)written >= sizeof(client->header)) {
        if (client->file_fd >= 0)
            close(client->file_fd);
        client->file_fd = -1;
        if (client->cached_file) {
            release_cache_entry(client->cached_file);
            client->cached_file = NULL;
        }
        set_error_response(client, 500, "Internal Server Error",
                           "Internal Server Error\n");
        return true;
    }
    client->header_len = (size_t)written;
    return true;
}

static bool write_response(client_t *client) {
    while (client->header_sent < client->header_len) {
        ssize_t sent = send(client->fd, client->header + client->header_sent,
                            client->header_len - client->header_sent,
                            MSG_NOSIGNAL);
        if (sent > 0) {
            client->header_sent += (size_t)sent;
            continue;
        }
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return true;
        return false;
    }
    if (client->head_only)
        return false;

    if (client->cached_file) {
        while (client->file_offset < client->file_size) {
            ssize_t sent = send(client->fd,
                                client->cached_file->data + client->file_offset,
                                (size_t)(client->file_size - client->file_offset),
                                MSG_NOSIGNAL);
            if (sent > 0) {
                client->file_offset += sent;
                continue;
            }
            if (sent < 0 && errno == EINTR)
                continue;
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return true;
            return false;
        }
        return false;
    }

    if (client->file_fd >= 0) {
        while (client->file_offset < client->file_size) {
            ssize_t sent = sendfile(client->fd, client->file_fd,
                                    &client->file_offset,
                                    (size_t)(client->file_size - client->file_offset));
            if (sent > 0)
                continue;
            if (sent < 0 && errno == EINTR)
                continue;
            if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                return true;
            return false;
        }
        return false;
    }

    while (client->body_sent < client->body_len) {
        ssize_t sent = send(client->fd, client->body + client->body_sent,
                            client->body_len - client->body_sent, MSG_NOSIGNAL);
        if (sent > 0) {
            client->body_sent += (size_t)sent;
            continue;
        }
        if (sent < 0 && errno == EINTR)
            continue;
        if (sent < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return true;
        return false;
    }
    return false;
}

static void handle_read(int epoll_fd, client_t *client, int root_fd) {
    for (;;) {
        ssize_t received = recv(client->fd, client->request + client->request_len,
                                REQUEST_CAP - client->request_len, 0);
        if (received > 0) {
            client->request_len += (size_t)received;
            client->request[client->request_len] = '\0';
            if (strstr(client->request, "\r\n\r\n")) {
                prepare_response(client, root_fd);
                if (set_write_event(epoll_fd, client) < 0)
                    close_client(epoll_fd, client);
                return;
            }
            if (client->request_len == REQUEST_CAP) {
                set_error_response(client, 431, "Request Header Fields Too Large",
                                   "Request Too Large\n");
                if (set_write_event(epoll_fd, client) < 0)
                    close_client(epoll_fd, client);
                return;
            }
            continue;
        }
        if (received == 0) {
            close_client(epoll_fd, client);
            return;
        }
        if (errno == EINTR)
            continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK)
            return;
        close_client(epoll_fd, client);
        return;
    }
}

static int make_listener(int port) {
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0)
        return -1;
    int reuse = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof(reuse)) < 0) {
        close(fd);
        return -1;
    }
    struct sockaddr_in address = {
        .sin_family = AF_INET,
        .sin_port = htons((uint16_t)port),
        .sin_addr.s_addr = htonl(INADDR_ANY),
    };
    if (bind(fd, (struct sockaddr *)&address, sizeof(address)) < 0 ||
        listen(fd, 4096) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

int main(int argc, char **argv) {
    const char *root = argc > 1 ? argv[1] : ".";
    long port = 8080;
    if (argc > 3) {
        fprintf(stderr, "Usage: %s [directory] [port]\n", argv[0]);
        return 2;
    }
    if (argc > 2) {
        char *end = NULL;
        errno = 0;
        port = strtol(argv[2], &end, 10);
        if (errno || !end || *end != '\0' || port < 1 || port > 65535) {
            fprintf(stderr, "Invalid port: %s\n", argv[2]);
            return 2;
        }
    }
    int root_fd = open(root, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (root_fd < 0) {
        perror("open document root");
        return 1;
    }
    int listener_fd = make_listener((int)port);
    if (listener_fd < 0) {
        perror("create listener");
        close(root_fd);
        return 1;
    }
    int epoll_fd = epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd < 0) {
        perror("epoll_create1");
        close(listener_fd);
        close(root_fd);
        return 1;
    }
    inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (inotify_fd < 0) {
        perror("inotify_init1");
        close(epoll_fd);
        close(listener_fd);
        close(root_fd);
        return 1;
    }
    struct epoll_event listener_event = {
        .events = EPOLLIN,
        .data.ptr = NULL,
    };
    struct epoll_event inotify_event = {
        .events = EPOLLIN,
        .data.ptr = &inotify_fd,
    };
    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, listener_fd, &listener_event) < 0 ||
        epoll_ctl(epoll_fd, EPOLL_CTL_ADD, inotify_fd, &inotify_event) < 0) {
        perror("epoll_ctl");
        close(inotify_fd);
        close(epoll_fd);
        close(listener_fd);
        close(root_fd);
        return 1;
    }

    struct sigaction action = {0};
    action.sa_handler = stop_server;
    sigemptyset(&action.sa_mask);
    sigaction(SIGINT, &action, NULL);
    sigaction(SIGTERM, &action, NULL);
    struct sigaction ignore_pipe = {0};
    ignore_pipe.sa_handler = SIG_IGN;
    sigemptyset(&ignore_pipe.sa_mask);
    sigaction(SIGPIPE, &ignore_pipe, NULL);
    printf("Serving %s on http://0.0.0.0:%ld\n", root, port);
    fflush(stdout);

    struct epoll_event events[MAX_EVENTS];
    while (!stopping) {
        int count = epoll_wait(epoll_fd, events, MAX_EVENTS, -1);
        if (count < 0) {
            if (errno == EINTR)
                continue;
            perror("epoll_wait");
            break;
        }
        for (int i = 0; i < count; i++) {
            void *event_data = events[i].data.ptr;
            if (!event_data) {
                for (;;) {
                    int client_fd = accept4(listener_fd, NULL, NULL,
                                            SOCK_NONBLOCK | SOCK_CLOEXEC);
                    if (client_fd < 0) {
                        if (errno == EINTR)
                            continue;
                        if (errno != EAGAIN && errno != EWOULDBLOCK)
                            perror("accept4");
                        break;
                    }
                    client_t *accepted = calloc(1, sizeof(*accepted));
                    if (!accepted) {
                        close(client_fd);
                        continue;
                    }
                    accepted->fd = client_fd;
                    accepted->file_fd = -1;
                    struct epoll_event event = {
                        .events = EPOLLIN,
                        .data.ptr = accepted,
                    };
                    if (epoll_ctl(epoll_fd, EPOLL_CTL_ADD, client_fd, &event) < 0) {
                        close(client_fd);
                        free(accepted);
                    }
                }
                continue;
            }
            if (event_data == &inotify_fd) {
                process_inotify_events();
                continue;
            }
            client_t *client = event_data;
            if (events[i].events & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) {
                close_client(epoll_fd, client);
                continue;
            }
            if (events[i].events & EPOLLIN) {
                handle_read(epoll_fd, client, root_fd);
                continue;
            }
            if (events[i].events & EPOLLOUT) {
                if (!write_response(client))
                    close_client(epoll_fd, client);
            }
        }
    }

    close(epoll_fd);
    close(inotify_fd);
    close(listener_fd);
    close(root_fd);
    return 0;
}
