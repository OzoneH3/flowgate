#include <winsock2.h>
#include <windows.h>
static HANDLE output;
static char ctrl[2048], trace[2048], child[2048], childctrl[2048], childtrace[2048];
static char *cat(char *p, const char *s) {
    while (*s)
        *p++ = *s++;
    return p;
}
static char *num(char *p, unsigned long long v) {
    if (v >= 10)
        p = num(p, v / 10);
    *p++ = '0' + v % 10;
    return p;
}
static unsigned scan(const char **s) {
    unsigned v = 0;
    while (**s == ' ')
        (*s)++;
    while (**s >= '0' && **s <= '9')
        v = v * 10 + *(*s)++ - '0';
    return v;
}
static void note(const char *msg, unsigned id, unsigned n, unsigned port, int result) {
    char buf[192];
    char *p = cat(buf, FG_ROLE " ");
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    p = num(p, GetCurrentProcessId());
    *p++ = ' ';
    p = num(p, GetTickCount64());
    *p++ = ' ';
    p = cat(p, msg);
    *p++ = ' ';
    p = num(p, id);
    *p++ = ' ';
    p = num(p, n);
    *p++ = ' ';
    p = num(p, port);
    *p++ = ' ';
    p = num(p, result);
    *p++ = ' ';
    p = num(p, ((ULONGLONG)ft.dwHighDateTime << 32) + ft.dwLowDateTime);
    *p++ = '\n';
    DWORD wrote;
    if (!WriteFile(output, buf, p - buf, &wrote, NULL))
        ExitProcess(97);
}
static unsigned env(char *name, char *b) {
    unsigned n = GetEnvironmentVariableA(name, b, 2048);
    if (n >= 2048)
        ExitProcess(96);
    return n;
}
static void launch(void) {
    if (!env("FG_CHILD", child) || !env("FG_CHILD_CTL", childctrl) ||
        !env("FG_CHILD_TRACE", childtrace))
        return;
    SetEnvironmentVariableA("FG_CHILD", NULL);
    SetEnvironmentVariableA("FG_CTRL", childctrl);
    SetEnvironmentVariableA("FG_TRACE", childtrace);
    static STARTUPINFOA si;
    static PROCESS_INFORMATION pi;
    si.cb = sizeof(si);
    if (!CreateProcessA(child, NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
        note("launch-fail", 0, 0, 0, GetLastError());
        ExitProcess(98);
    }
    note("launched", 0, pi.dwProcessId, 0, 0);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}
static SOCKET s = INVALID_SOCKET;
static void release(void) {
    if (s != INVALID_SOCKET)
        closesocket(s);
    s = INVALID_SOCKET;
}
static int open_tcp(SOCKET sock, struct sockaddr_in *a) {
    unsigned long mode = 1;
    if (ioctlsocket(sock, FIONBIO, &mode))
        return WSAGetLastError();
    if (connect(sock, (struct sockaddr *)a, sizeof(*a))) {
        int e = WSAGetLastError();
        if (e != WSAEWOULDBLOCK)
            return e;
        fd_set writes, errors;
        FD_ZERO(&writes);
        FD_ZERO(&errors);
        FD_SET(sock, &writes);
        FD_SET(sock, &errors);
        struct timeval tv;
        tv.tv_sec = 6;
        tv.tv_usec = 0;
        int n = select(0, NULL, &writes, &errors, &tv);
        if (n == 0)
            return WSAETIMEDOUT;
        if (n < 0)
            return WSAGetLastError();
        int len = sizeof(e);
        if (getsockopt(sock, SOL_SOCKET, SO_ERROR, (char *)&e, &len))
            return WSAGetLastError();
        if (e)
            return e;
    }
    mode = 0;
    if (ioctlsocket(sock, FIONBIO, &mode))
        return WSAGetLastError();
    return 0;
}
#include "extra.c.inc"
#include "echo.c.inc"
static void run(const char *line) {
    unsigned id = scan(&line), op = scan(&line), local = scan(&line), peer = scan(&line),
             count = scan(&line), hz = scan(&line), hold = scan(&line);
    note("begin", id, op, local, 0);
    if (op == 0) {
        release();
        note("exit", id, 0, 0, 0);
        WSACleanup();
        ExitProcess(0);
    }
    if (op == 4) {
        release();
        note("done", id, 0, local, 0);
        return;
    }
    if (!count || count > 99999 || local < 1024 || local + count > 65535 ||
        (op != 11 && (peer < 1024 || peer > 65535)))
        ExitProcess(93);
    struct sockaddr_in a, l;
    a.sin_family = l.sin_family = AF_INET;
    for (unsigned i = 0; i < 8; i++)
        a.sin_zero[i] = l.sin_zero[i] = 0;
    a.sin_addr.s_addr = htonl(0x0a4f0002);
    a.sin_port = htons(peer);
    l.sin_addr.s_addr = htonl(0x0a4f0001);
    ULONGLONG elapsed = steady();
    ULONGLONG start = GetTickCount64();
    for (unsigned i = 0; i < count; i++) {
        unsigned port = local + (op == 2 ? i : 0);
        if (op == 10) {
            if (!hz)
                ExitProcess(78);
            if (i)
                echo_until(id, local, peer, elapsed + 1000000ULL * i / hz);
        } else if (hz) {
            ULONGLONG until = start + 1000ULL * i / hz;
            while (GetTickCount64() < until)
                Sleep(1);
        }
        if (op == 12) {
            share(id, op, local, peer);
            break;
        }
        if ((!i && op != 5) || op == 2 || op == 3) {
            release();
            s = socket(AF_INET, (op == 3 || op == 9) ? SOCK_STREAM : SOCK_DGRAM, 0);
            l.sin_port = htons(port);
            if (s == INVALID_SOCKET || bind(s, (struct sockaddr *)&l, sizeof(l))) {
                note("bind-fail", id, i, port, WSAGetLastError());
                break;
            }
            note("bound", id, i, port, 0);
            if (op == 8 || op == 9) {
                passive(id, op, local);
                break;
            }
            if (op == 11) {
                share(id, op, local, peer);
                break;
            }
            if (op == 7 && connect(s, (struct sockaddr *)&a, sizeof(a))) {
                note("connect-fail", id, i, port, WSAGetLastError());
                break;
            }
            if (op == 3) {
                int r = open_tcp(s, &a);
                if (r) {
                    note("connect-fail", id, i, port, r);
                    release();
                    break;
                }
            }
        }
        char buf[96];
        char *p = cat(buf, FG_ROLE "/");
        p = num(p, GetCurrentProcessId());
        *p++ = '/';
        p = num(p, id);
        *p++ = '/';
        p = num(p, i);
        *p++ = '/';
        p = num(p, port);
        note("sending", id, i, port, 0);
        int n =
            ((op == 3 || op == 7) ? send(s, buf, p - buf, 0)
                                  : sendto(s, buf, p - buf, 0, (struct sockaddr *)&a, sizeof(a)));
        if (n != p - buf) {
            note("send-fail", id, i, port, WSAGetLastError());
            break;
        }
        note("sent", id, i, port, n);
        if (hold)
            Sleep(hold);
        if (op == 2 || op == 3) {
            release();
            note("closed", id, i, port, 0);
        }
    }
    if (op == 10)
        echo_until(id, local, peer, elapsed + 1000000ULL * count / hz + 300000);
    note("done", id, count, local, 0);
}
void mainCRTStartup(void) {
    if (!env("FG_CTRL", ctrl) || !env("FG_TRACE", trace))
        ExitProcess(99);
    output = CreateFileA(trace, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                         OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (output == INVALID_HANDLE_VALUE)
        ExitProcess(95);
    WSADATA w;
    if (WSAStartup(0x202, &w))
        ExitProcess(94);
    note("ready", 0, 0, 0, 0);
    launch();
    HANDLE input = CreateFileA(ctrl, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (input == INVALID_HANDLE_VALUE)
        ExitProcess(92);
    ULONGLONG end = GetTickCount64() + 900000;
    while (GetTickCount64() < end) {
        char b[256];
        DWORD n = 0;
        if (!ReadFile(input, b, 128, &n, NULL) && GetLastError() != ERROR_HANDLE_EOF)
            ExitProcess(91);
        if (!n) {
            Sleep(12);
            continue;
        }
        if (n != 128)
            ExitProcess(90);
        b[n] = 0;
        run(b);
    }
    ExitProcess(89);
}
