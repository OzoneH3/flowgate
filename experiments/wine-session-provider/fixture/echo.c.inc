/* Dedicated isolated timing control. Validate each echo's source and full token. */
static ULONGLONG steady(void) {
    LARGE_INTEGER t, f;
    QueryPerformanceCounter(&t);
    QueryPerformanceFrequency(&f);
    return t.QuadPart * 1000000ULL / f.QuadPart;
}
static void echo_until(unsigned id, unsigned port, unsigned peer, ULONGLONG end) {
    for (;;) {
        ULONGLONG t = steady();
        if (t >= end)
            return;
        long us = (long)(end - t);
        struct timeval tv = {us / 1000000, us % 1000000};
        fd_set readers;
        FD_ZERO(&readers);
        FD_SET(s, &readers);
        int n = select(0, &readers, 0, 0, &tv);
        if (n == 0)
            continue;
        if (n < 0) {
            note("select-fail", id, 0, port, WSAGetLastError());
            ExitProcess(67);
        }
        char buf[128];
        struct sockaddr_in source;
        int size = sizeof(source);
        n = recvfrom(s, buf, sizeof(buf) - 1, 0, (struct sockaddr *)&source, &size);
        if (n < 1 || source.sin_addr.s_addr != htonl(0x0a4f0002) || ntohs(source.sin_port) != peer)
            ExitProcess(68);
        buf[n] = 0;
        const char *q = buf;
        for (int i = 0; i < 3; i++) {
            while (*q && *q != '/')
                q++;
            if (!*q)
                ExitProcess(69);
            q++;
        }
        unsigned index = scan(&q);
        char expected[128];
        char *p = cat(expected, FG_ROLE "/");
        p = num(p, GetCurrentProcessId());
        *p++ = '/';
        p = num(p, id);
        *p++ = '/';
        p = num(p, index);
        *p++ = '/';
        p = num(p, port);
        *p = 0;
        if (p - expected != n || lstrcmpA(buf, expected))
            ExitProcess(70);
        note("echo", id, index, port, n);
    }
}
