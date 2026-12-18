/* Standard POSIX.1-2024 / glibc Linux x86_64 non-variadic declarations for accept4(2),
   secure_getenv(3), __open_2(2), fstat(2), and getpid(2) without glibc's __USE_GNU
   __SOCKADDR_ARG transparent union macro or variadic open(2). */
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <stdlib.h>
#include <unistd.h>

extern int accept4(int __fd, struct sockaddr *__addr, socklen_t *__addr_len, int __flags);
extern char *secure_getenv(const char *__name);
extern int __open_2(const char *__path, int __oflag);
extern int fstat(int __fd, struct stat *__buf);
extern pid_t getpid(void);
