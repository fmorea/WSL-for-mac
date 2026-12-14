/* Resolve interpreter names exclusively through the existing guest resolver.
   Keep a single optional argument, including its internal whitespace. */
static int script_args(char *root,char **name,char **binary,char **prefix){
 int count=0;
 for(int depth=0;;depth++){
  unsigned char buf[257];
  FILE *f=fopen(*binary,"rb");
  if(!f){perror(*binary);exit(126);}
  size_t n=fread(buf,1,256,f);
  int bad=ferror(f);fclose(f);
  if(bad)fail("cannot read guest executable");
  if(n<2||buf[0]!='#'||buf[1]!='!')return count;
  if(depth>=4)fail("too many nested guest interpreters");
  unsigned char *end=memchr(buf,'\n',n);
  if(!end&&n==256)fail("guest interpreter line too long");
  if(!end)end=buf+n;
  if(memchr(buf,0,(size_t)(end-buf)))fail("invalid guest interpreter line");
  while(end>buf+2&&(end[-1]==' '||end[-1]=='\t'))end--;
  *end=0;
  char *line=strdup((char*)buf+2);
  if(!line)fail("allocation");
  line+=strspn(line," \t");
  if(*line!='/')fail("absolute Linux interpreter path required");
  char *opt=line+strcspn(line," \t");
  if(*opt){*opt++=0;opt+=strspn(opt," \t");}
  char *next=resolve(root,line);
  if(!next){fprintf(stderr,"wsl: guest interpreter unavailable: %s\n",line);exit(127);}
  int extra=*opt?2:1;
  memmove(prefix+extra,prefix,(size_t)count*sizeof *prefix);
  if(*opt)prefix[0]=opt;
  prefix[extra-1]=*name;
  count+=extra;
  *name=line;*binary=next;
 }
}
