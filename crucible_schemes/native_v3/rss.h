/* Platform-specific kernel RSS observations, not algorithm working RAM.
 * Linux getrusage can retain a pre-exec launcher's high-water; VmHWM reads
 * the current mm instead. Missing/invalid proc observations fail closed.
 */
#ifndef CRUCIBLE_RSS_H
#define CRUCIBLE_RSS_H
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/resource.h>

static inline int ce_rss_from_status(FILE *stream, size_t *bytes) {
    char line[256]; size_t value=0; int found=0;
    while(fgets(line,sizeof(line),stream)) {
        if(strncmp(line,"VmHWM:",6)) {
            /* A long unrelated field (e.g. Groups) is not another field. */
            if(!strchr(line,'\n')) {
                int ch; do { ch=fgetc(stream); } while(ch!=EOF && ch!='\n');
            }
            continue;
        }
        if(found++ || !strchr(line,'\n')) return 0;
        const char *p=line+6;
        if(*p!=' ' && *p!='\t') return 0;
        while(*p==' ' || *p=='\t') p++;
        if(*p<'0' || *p>'9') return 0;
        while(*p>='0' && *p<='9') {
            size_t digit=(size_t)(*p++-'0');
            if(value>(SIZE_MAX-digit)/10) return 0;
            value=value*10+digit;
        }
        if(*p!=' ' && *p!='\t') return 0;
        while(*p==' ' || *p=='\t') p++;
        if(strcmp(p,"kB\n") || !value || value>SIZE_MAX/1024) return 0;
    }
    if(ferror(stream) || !found) return 0;
    *bytes=value*1024;
    return 1;
}

static inline int ce_process_peak_rss(size_t *bytes) {
#if defined(__linux__)
    FILE *stream=fopen("/proc/self/status","r");
    if(!stream) return 0;
    int ok=ce_rss_from_status(stream,bytes);
    if(fclose(stream)) return 0;
    return ok;
#elif defined(__APPLE__)
    struct rusage usage;
    if(getrusage(RUSAGE_SELF,&usage) || usage.ru_maxrss<=0) return 0;
    *bytes=(size_t)usage.ru_maxrss;
    return 1;
#else
    (void)bytes;
    return 0; /* Unsupported is unavailable, never a fabricated zero. */
#endif
}
#endif
