/* Native identity bootstrap: bounded parser for local Linux account files. */
#ifndef WSL0241_IDENTITY_PARSER_H
#define WSL0241_IDENTITY_PARSER_H
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <stdio.h>
static int i24_name(const char *s) {
    size_t n=strlen(s); if(!n||n>32||!((s[0]>='a'&&s[0]<='z')||s[0]=='_'))return 0;
    for(size_t i=1;i<n;i++)if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='_'||s[i]=='-'))return 0;
    return 1;
}
static int i24_num(const char *s,uint32_t *v) {
    if(!*s)return -1;
    uint64_t n=0; for(;*s;s++){if(*s<'0'||*s>'9')return -1;n=n*10+(unsigned)(*s-'0');if(n>=UINT32_MAX)return -1;}
    *v=(uint32_t)n;return 0;
}
/* 1 exact match, 0 absent, -1 malformed/collision. Never reassign an ID. */
static int i24_passwd(char *text,const char *name,uint32_t uid,uint32_t gid,const char *home) {
    int found=0;char *line;
    while((line=strsep(&text,"\n"))!=NULL){
        if(!*line||*line=='#')continue;
        char *f[7],*p=line;for(int i=0;i<7;i++){f[i]=strsep(&p,":");if(!f[i])return -1;}
        uint32_t u,g;if(p||!*f[0]||i24_num(f[2],&u)||i24_num(f[3],&g))return -1;
        if(strcmp(f[0],name)&&u!=uid)continue;
        if(found||strcmp(f[0],name)||u!=uid||g!=gid||strcmp(f[5],home))return -1;
        found=1;
    }
    return found;
}
static int i24_group(char *text,uint32_t gid){
    int found=0;char *line;
    while((line=strsep(&text,"\n"))!=NULL){
        if(!*line||*line=='#')continue;
        char *f[4],*p=line;for(int i=0;i<4;i++){f[i]=strsep(&p,":");if(!f[i])return -1;}
        uint32_t g;if(p||!*f[0]||i24_num(f[2],&g))return -1;
        if(g==gid){if(found)return -1;found=1;}
    }return found;
}
#endif
