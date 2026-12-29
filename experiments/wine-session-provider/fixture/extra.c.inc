static char sharing[2048], incoming[2048];
static void passive(unsigned id, unsigned op, unsigned local) {
    if (op == 9 && listen(s, 4)) {
        note("listen-error", id, 0, local, WSAGetLastError());
        return;
    }
    note("waiting", id, op, local, 0);
    fd_set readers;
    FD_ZERO(&readers);
    FD_SET(s, &readers);
    struct timeval tv;
    tv.tv_sec = 4;
    tv.tv_usec = 0;
    int n = select(0, &readers, NULL, NULL, &tv);
    if (n <= 0) {
        note(n ? "select-fail" : "timeout", id, 0, local, n ? WSAGetLastError() : 0);
        return;
    }
    char data[256];
    struct sockaddr_in addr;
    int size = sizeof(addr);
    SOCKET in = s;
    if (op == 9) {
        in = accept(s, (struct sockaddr *)&addr, &size);
        if (in == INVALID_SOCKET) {
            note("accept-fail", id, 0, local, WSAGetLastError());
            return;
        }
        int ms = 1200;
        setsockopt(in, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof(ms));
        n = recv(in, data, 250, 0);
        closesocket(in);
    } else
        n = recvfrom(s, data, 250, 0, (struct sockaddr *)&addr, &size);
    if (n < 1) {
        note("read-fail", id, 0, local, WSAGetLastError());
        return;
    }
    note("received", id, ntohs(addr.sin_port), local, n);
    if (!env("FG_IN", incoming))
        ExitProcess(74);
    HANDLE f = CreateFileA(incoming, FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    data[n++] = '\n';
    DWORD z;
    if (f == INVALID_HANDLE_VALUE || !WriteFile(f, data, n, &z, NULL))
        ExitProcess(73);
    CloseHandle(f);
}
static int share(unsigned id, unsigned op, unsigned local, unsigned peer) {
    if (!env("FG_SHARE", sharing))
        ExitProcess(72);
    static WSAPROTOCOL_INFOA info;
    DWORD z;
    if (op == 11) {
        if (WSADuplicateSocketA(s, peer, &info)) {
            note("dup-fail", id, peer, local, WSAGetLastError());
            return -1;
        }
        HANDLE f = CreateFileA(sharing, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                               CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (f == INVALID_HANDLE_VALUE || !WriteFile(f, &info, sizeof(info), &z, NULL) ||
            z != sizeof(info))
            ExitProcess(71);
        CloseHandle(f);
        note("duplicated", id, peer, local, 0);
        return 0;
    }
    HANDLE f = CreateFileA(sharing, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE || !ReadFile(f, &info, sizeof(info), &z, NULL) ||
        z != sizeof(info))
        ExitProcess(70);
    CloseHandle(f);
    release();
    s = WSASocketA(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &info, 0, 0);
    if (s == INVALID_SOCKET) {
        note("import-fail", id, peer, local, WSAGetLastError());
        return -2;
    }
    struct sockaddr_in a;
    int len = sizeof(a);
    if (getsockname(s, (struct sockaddr *)&a, &len) || ntohs(a.sin_port) != local) {
        note("import-mismatch", id, peer, local, WSAGetLastError());
        return -3;
    }
    note("imported", id, 0, local, 0);
    return 0;
}
