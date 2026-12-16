/* Standard POSIX.1-2024 / glibc Linux x86_64 declarations for accept4(2) and secure_getenv(3)
   without glibc's __USE_GNU __SOCKADDR_ARG transparent union macro. */
#include <sys/socket.h>
#include <stdlib.h>

extern int accept4(int __fd, struct sockaddr *__addr, socklen_t *__addr_len, int __flags);
extern char *secure_getenv(const char *__name);
