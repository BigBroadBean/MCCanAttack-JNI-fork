// 读取 ESP 状态共享内存 (Local\PhantomEsp_<pid>) 供调试验证
// 编译: g++ -O2 -static -o esp_reader.exe esp_reader.cpp
// 用法: esp_reader <pid>
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#pragma pack(push,1)
struct EspStatus {
    DWORD magic, version, pid;
    volatile LONG espReady, espEnabled, hookInstalled, hookCalls, entityCount, livingCount, validCount;
    char firstEntityName[64];
    double firstEntityX, firstEntityY, firstEntityZ;
    char errMsg[128];
};
#pragma pack(pop)
int main(int argc, char** argv) {
    if (argc < 2) { printf("usage: esp_reader <pid>\n"); return 1; }
    char name[64];
    snprintf(name, sizeof(name), "Local\\PhantomEsp_%s", argv[1]);
    HANDLE m = OpenFileMappingA(FILE_MAP_READ, FALSE, name);
    if (!m) { printf("open fail %lu\n", GetLastError()); return 1; }
    EspStatus* s = (EspStatus*)MapViewOfFile(m, FILE_MAP_READ, 0, 0, 0);
    if (!s) { printf("map fail\n"); return 1; }
    printf("magic=%08X version=%lu pid=%lu\n", s->magic, s->version, s->pid);
    printf("espReady=%ld espEnabled=%ld\n", s->espReady, s->espEnabled);
    printf("hookInstalled=%ld hookCalls=%ld\n", s->hookInstalled, s->hookCalls);
    printf("entities=%ld living=%ld valid=%ld\n", s->entityCount, s->livingCount, s->validCount);
    printf("first=[%s] pos=(%.2f, %.2f, %.2f)\n", s->firstEntityName,
           s->firstEntityX, s->firstEntityY, s->firstEntityZ);
    printf("errMsg=[%s]\n", s->errMsg);
    UnmapViewOfFile(s); CloseHandle(m);
    return 0;
}
