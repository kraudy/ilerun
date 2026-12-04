#define _POSIX_C_SOURCE 200809L
#include "ibmi_store.h"

#include <errno.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void usage(FILE *f)
{
    fputs("usage:\n"
          "  ibmistore create --dds FILE [--ref FILE ...] [--native-layouts TSV [--native-keys TSV]] --out DIR\n"
          "  ibmistore import --store DIR --hex ROWS\n"
          "  ibmistore dump --store DIR\n"
          "  ibmistore verify --store DIR\n"
          "  ibmistore session --store DIR [--mode input|update|output] --script FILE\n"
          "  ibmistore OP --store DIR [--mode MODE] [--key HEX] [--record HEX]\n"
          "  OP: open close setll setgt read readp chain reade readpe write update delete\n",
          f);
}

static int layout_matches_native_tsv(const IbmiStoreLayout *layout,
                                     const char *path)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0, fields = 0;
    ssize_t got;
    int match = 1;
    if (!f) return -1;
    while ((got = getline(&line, &cap, f)) >= 0) {
        char *save = NULL, *v[10];
        size_t i;
        char num[32];
        if (got && line[got - 1] == '\n') line[--got] = '\0';
        if (!got || line[0] == '#') continue;
        for (i = 0; i < 10; i++) v[i] = strtok_r(i ? NULL : line, "\t", &save);
        if (!v[9] || strcmp(v[0], layout->name)) continue;
        if (fields >= layout->field_count) { match = 0; continue; }
        {
            const IbmiStoreField *field = &layout->fields[fields];
            const char *type = field->type == IBMI_FIELD_CHAR ? "CHAR" :
                field->type == IBMI_FIELD_BIN ? "BIN" :
                field->type == IBMI_FIELD_PACKED ? "PACKED" :
                field->type == IBMI_FIELD_ZONED ? "ZONED" :
                field->type == IBMI_FIELD_VARCHAR ? "VARCHAR" :
                field->type == IBMI_FIELD_DATE ? "DATE" :
                field->type == IBMI_FIELD_TIME ? "TIME" : "TIMESTAMP";
            int temporal = field->type == IBMI_FIELD_DATE ||
                    field->type == IBMI_FIELD_TIME ||
                    field->type == IBMI_FIELD_TIMESTAMP;
            (void)snprintf(num, sizeof(num), "%u", layout->record_length);
            if (strcmp(v[1], num)) match = 0;
            (void)snprintf(num, sizeof(num), "%zu", fields + 1);
            if (strcmp(v[2], num) || strcmp(v[3], field->name)
                    || strcmp(v[4], type)) match = 0;
            if (temporal) {
                (void)snprintf(num, sizeof(num), "%u", field->length);
                if (strcmp(v[5], num) || strcmp(v[7], num)
                        || strcmp(v[6], "0") || strcmp(v[9], "dds-derived")) match = 0;
            } else {
                (void)snprintf(num, sizeof(num), "%u",
                        field->digits ? field->digits : field->length);
                if (strcmp(v[5], num)) match = 0;
                (void)snprintf(num, sizeof(num), "%u", field->decimals);
                if (strcmp(v[6], num)) match = 0;
                (void)snprintf(num, sizeof(num), "%u", field->length);
                if (strcmp(v[7], num)) match = 0;
                if (field->type == IBMI_FIELD_CHAR && strcmp(v[8], "273"))
                    match = 0;
                if (strcmp(v[9], "native")) match = 0;
            }
        }
        fields++;
    }
    free(line);
    if (ferror(f) || fclose(f)) return -1;
    return match && fields == layout->field_count;
}
static int layout_matches_native_keys_tsv(const IbmiStoreLayout *layout,
                                          const char *path)
{
    FILE *f = fopen(path, "r");
    char *line = NULL;
    size_t cap = 0, keys = 0;
    ssize_t got;
    int match = 1;
    if (!f) return -1;
    while ((got = getline(&line, &cap, f)) >= 0) {
        char *v[11] = {0};
        size_t i, columns = 1;
        char num[32];
        if (got && line[got - 1] == '\n') line[--got] = '\0';
        if (!got || line[0] == '#') continue;
        v[0] = line;
        for (i = 1; i < 11; i++) {
            char *tab = strchr(v[i - 1], '\t');
            if (tab == NULL) break;
            *tab = '\0';
            v[i] = tab + 1;
            columns = i + 1;
        }
        if (columns < 11 || strcmp(v[0], layout->name)) continue;
        if (layout->key_count == 0) {
            if (keys != 0 || strcmp(v[1], "A") || strcmp(v[2], "")
                    || strcmp(v[3], "0") || strcmp(v[4], "")
                    || strcmp(v[5], "") || strcmp(v[6], "")
                    || strcmp(v[7], "") || strcmp(v[8], "")
                    || strcmp(v[9], "") || strcmp(v[10], "native")) match = 0;
        } else {
            if (keys >= layout->key_count) { match = 0; continue; }
            {
                const IbmiStoreKeyField *key = &layout->keys[keys];
                const IbmiStoreField *field = &layout->fields[key->field_index];
                const char *apsin = field->type == IBMI_FIELD_PACKED
                        || field->type == IBMI_FIELD_ZONED ? "S" : "N";
                (void)snprintf(num, sizeof(num), "%zu", keys + 1);
                if (strcmp(v[1], "K") || strcmp(v[2], layout->unique ? "Y" : "N")
                        || strcmp(v[3], num) || strcmp(v[4], field->name)
                        || strcmp(v[5], key->descending ? "D" : "A")
                        || strcmp(v[6], layout->logical ? layout->physical_file : "")
                        || strcmp(v[10], "native")) match = 0;
                if (!strcmp(v[4], field->name)
                        && (strcmp(v[7], apsin) || strcmp(v[8], "N")
                            || strcmp(v[9], "N"))) {
                    fprintf(stderr, "ibmistore create: unsupported key mode for %s.%s: APKSIN=%s APKZD=%s APKASQ=%s\n",
                            layout->name, field->name, v[7], v[8], v[9]);
                    match = 0;
                }
            }
        }
        keys++;
    }
    free(line);
    if (ferror(f) || fclose(f)) return -1;
    if (layout->key_count == 0) return match && keys == 1;
    return match && keys == layout->key_count;
}
static int from_hex(const char *hex, uint8_t *out, size_t cap, size_t *size)
{
    size_t n=strlen(hex), i;
    if ((n&1u) || n/2>cap) return -1;
    for(i=0;i<n/2;i++) {
        unsigned a,b;
        char x=hex[i*2], y=hex[i*2+1];
        a=x>='0'&&x<='9'?(unsigned)(x-'0'):x>='a'&&x<='f'?(unsigned)(x-'a'+10):x>='A'&&x<='F'?(unsigned)(x-'A'+10):16;
        b=y>='0'&&y<='9'?(unsigned)(y-'0'):y>='a'&&y<='f'?(unsigned)(y-'a'+10):y>='A'&&y<='F'?(unsigned)(y-'A'+10):16;
        if(a>15||b>15) return -1;
        out[i]=(uint8_t)((a<<4)|b);
    }
    *size=n/2; return 0;
}
static void print_hex(const uint8_t *bytes,size_t size)
{
    static const char hex[]="0123456789abcdef";
    size_t i;
    for(i=0;i<size;i++) { putchar(hex[bytes[i]>>4]); putchar(hex[bytes[i]&15]); }
}
static int parse_mode(const char *s, IbmiStoreMode *mode)
{
    if(!strcmp(s,"input")) *mode=IBMI_STORE_INPUT;
    else if(!strcmp(s,"update")) *mode=IBMI_STORE_UPDATE;
    else if(!strcmp(s,"output")) *mode=IBMI_STORE_OUTPUT;
    else return -1;
    return 0;
}
static int expected_status(IbmiStoreStatus s)
{
    return s==IBMI_STORE_OK||s==IBMI_STORE_NOT_FOUND||s==IBMI_STORE_EOF
        ||s==IBMI_STORE_BOF||s==IBMI_STORE_DUPLICATE_KEY
        ||s==IBMI_STORE_BAD_KEY||s==IBMI_STORE_NOT_OPEN;
}
static void print_status(const char *op, IbmiStoreStatus s)
{
    printf("%s status=%s\n",op,ibmi_store_status_name(s));
}
static void print_row(const char *op, IbmiStoreStatus s,const uint8_t *row,
                      size_t row_size,uint64_t ordinal)
{
    printf("%s status=%s",op,ibmi_store_status_name(s));
    if(s==IBMI_STORE_OK) {
        printf(" ordinal=%" PRIu64 " record_hex=",ordinal);
        print_hex(row,row_size);
    }
    putchar('\n');
}
typedef enum { ARG_NONE, ARG_KEY, ARG_RECORD } ArgumentKind;
typedef IbmiStoreStatus (*OperationFn)(IbmiStore *, const uint8_t *, size_t,
                                       const uint8_t *, size_t, uint8_t *,
                                       uint64_t *);
typedef struct {
    const char *name;
    ArgumentKind first, second;
    int returns_record;
    OperationFn invoke;
} Operation;

static IbmiStoreStatus run_read(IbmiStore *s,const uint8_t *k,size_t ks,
                                const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)k;(void)ks;(void)r;(void)rs; return ibmi_store_read(s,out,IBMI_STORE_MAX_RECORD_LENGTH,ord); }
static IbmiStoreStatus run_readp(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)k;(void)ks;(void)r;(void)rs; return ibmi_store_readp(s,out,IBMI_STORE_MAX_RECORD_LENGTH,ord); }
static IbmiStoreStatus run_setll(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)r;(void)rs;(void)out;(void)ord; return ibmi_store_setll(s,k,ks); }
static IbmiStoreStatus run_setgt(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)r;(void)rs;(void)out;(void)ord; return ibmi_store_setgt(s,k,ks); }
static IbmiStoreStatus run_high(IbmiStore *s,const uint8_t *k,size_t ks,
                                const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)k;(void)ks;(void)r;(void)rs;(void)out;(void)ord; return ibmi_store_setgt_high(s); }
static IbmiStoreStatus run_chain(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)r;(void)rs; return ibmi_store_chain(s,k,ks,out,IBMI_STORE_MAX_RECORD_LENGTH,ord); }
static IbmiStoreStatus run_reade(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)r;(void)rs; return ibmi_store_reade(s,k,ks,out,IBMI_STORE_MAX_RECORD_LENGTH,ord); }
static IbmiStoreStatus run_readpe(IbmiStore *s,const uint8_t *k,size_t ks,
                                  const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)r;(void)rs; return ibmi_store_readpe(s,k,ks,out,IBMI_STORE_MAX_RECORD_LENGTH,ord); }
static IbmiStoreStatus run_write(IbmiStore *s,const uint8_t *k,size_t ks,
                                 const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{ (void)k;(void)ks;(void)out; return ibmi_store_write(s,r,rs,ord); }
static IbmiStoreStatus run_update(IbmiStore *s,const uint8_t *k,size_t ks,
                                  const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{
    IbmiStoreStatus status=ibmi_store_chain(s,k,ks,out,IBMI_STORE_MAX_RECORD_LENGTH,ord);
    return status==IBMI_STORE_OK ? ibmi_store_update(s,r,rs) : status;
}
static IbmiStoreStatus run_delete(IbmiStore *s,const uint8_t *k,size_t ks,
                                  const uint8_t *r,size_t rs,uint8_t *out,uint64_t *ord)
{
    (void)r;(void)rs;
    IbmiStoreStatus status=ibmi_store_chain(s,k,ks,out,IBMI_STORE_MAX_RECORD_LENGTH,ord);
    return status==IBMI_STORE_OK ? ibmi_store_delete(s) : status;
}
static const Operation operations[] = {
    {"read",ARG_NONE,ARG_NONE,1,run_read}, {"readp",ARG_NONE,ARG_NONE,1,run_readp},
    {"setll",ARG_KEY,ARG_NONE,0,run_setll}, {"setgt",ARG_KEY,ARG_NONE,0,run_setgt},
    {"chain",ARG_KEY,ARG_NONE,1,run_chain}, {"reade",ARG_KEY,ARG_NONE,1,run_reade},
    {"readpe",ARG_KEY,ARG_NONE,1,run_readpe}, {"write",ARG_RECORD,ARG_NONE,0,run_write},
    {"update",ARG_KEY,ARG_RECORD,0,run_update}, {"delete",ARG_KEY,ARG_NONE,0,run_delete}
};
static IbmiStoreStatus run_operation(IbmiStore *s,const char *op,
                                     const char *arg1,const char *arg2)
{
    uint8_t key[IBMI_STORE_MAX_RECORD_LENGTH],row[IBMI_STORE_MAX_RECORD_LENGTH];
    uint8_t out[IBMI_STORE_MAX_RECORD_LENGTH];
    size_t key_size=0,row_size=0,i;
    uint64_t ordinal=0;
    IbmiStoreStatus status;
    const IbmiStoreLayout *layout=ibmi_store_layout(s);
    const Operation *operation=NULL;
    if(!strcmp(op,"open")) { status=s?IBMI_STORE_OK:IBMI_STORE_NOT_OPEN; print_status(op,status); return status; }
    if(!strcmp(op,"close")) { status=ibmi_store_close(s); print_status(op,status); return status; }
    if(!s) return IBMI_STORE_NOT_OPEN;
    for(i=0;i<sizeof(operations)/sizeof(operations[0]);i++)
        if(!strcmp(op,operations[i].name)) { operation=&operations[i]; break; }
    if(!operation) return IBMI_STORE_BAD_KEY;
    if(operation->first!=ARG_NONE) {
        if(!arg1 || (operation->first==ARG_KEY && !strcmp(op,"setgt")&&!strcmp(arg1,"*HIVAL"))) {
            if(operation->first==ARG_KEY && !strcmp(op,"setgt") && arg1 && !strcmp(arg1,"*HIVAL"))
                status=run_high(s,NULL,0,NULL,0,out,&ordinal);
            else status=IBMI_STORE_BAD_KEY;
        } else if(operation->first==ARG_KEY) {
            if(from_hex(arg1,key,sizeof(key),&key_size)!=0) status=IBMI_STORE_BAD_KEY;
            else if(operation->second==ARG_RECORD) {
                if(!arg2||from_hex(arg2,row,sizeof(row),&row_size)!=0) status=IBMI_STORE_BAD_KEY;
                else status=operation->invoke(s,key,key_size,row,row_size,out,&ordinal);
            } else status=operation->invoke(s,key,key_size,NULL,0,out,&ordinal);
        } else if(from_hex(arg1,row,sizeof(row),&row_size)!=0) status=IBMI_STORE_BAD_KEY;
        else status=operation->invoke(s,NULL,0,row,row_size,out,&ordinal);
    } else status=operation->invoke(s,NULL,0,NULL,0,out,&ordinal);
    if(operation->returns_record) print_row(op,status,out,layout->record_length,ordinal);
    else print_status(op,status);
    return status;
}
static int read_hex_rows(const char *path,uint32_t record_length,
                         uint8_t **out,size_t *count,char *err,size_t cap)
{
    FILE *f=fopen(path,"r");
    char *line=NULL;
    size_t linecap=0, used=0, rows=0, capbytes=0;
    uint8_t *data=NULL;
    ssize_t got;
    unsigned line_number=0;
    if(!f) { snprintf(err,cap,"%s: %s",path,strerror(errno)); return -1; }
    while((got=getline(&line,&linecap,f))>=0) {
        size_t n=(size_t)got, i, bytes;
        uint8_t row[IBMI_STORE_MAX_RECORD_LENGTH];
        line_number++;
        while(n&&(line[n-1]=='\n'||line[n-1]=='\r')) line[--n]='\0';
        if(n==0||line[0]=='#') continue;
        if(n!=record_length*2u||from_hex(line,row,sizeof(row),&bytes)!=0||bytes!=record_length) {
            snprintf(err,cap,"%s:%u: expected exactly %u bytes of hex",path,line_number,record_length);
            free(data); free(line); fclose(f); return -1;
        }
        if(rows==SIZE_MAX||used>SIZE_MAX-record_length) {
            snprintf(err,cap,"%s:%u: too many rows",path,line_number);
            free(data); free(line); fclose(f); return -1;
        }
        if(used+record_length>capbytes) {
            size_t newcap=capbytes?capbytes:4096;
            uint8_t *next;
            while(newcap<used+record_length) {
                if(newcap>SIZE_MAX/2) { newcap=used+record_length; break; }
                newcap*=2;
            }
            next=realloc(data,newcap);
            if(!next) { snprintf(err,cap,"out of memory importing rows"); free(data); free(line); fclose(f); return -1; }
            data=next; capbytes=newcap;
        }
        for(i=0;i<record_length;i++) data[used+i]=row[i];
        used+=record_length; rows++;
    }
    free(line);
    if(ferror(f)||fclose(f)) { snprintf(err,cap,"%s: read failed",path); free(data); return -1; }
    *out=data; *count=rows; return 0;
}
static int do_create(int argc,char **argv)
{
    const char *dds=NULL,*out=NULL,*native_layouts=NULL,*native_keys=NULL,*refs[IBMI_STORE_MAX_REFS];
    size_t ref_count=0,i;
    IbmiStoreLayout layout;
    char err[512];
    for(i=2;i<(size_t)argc;i++) {
        if(!strcmp(argv[i],"--dds")&&i+1<(size_t)argc) dds=argv[++i];
        else if(!strcmp(argv[i],"--out")&&i+1<(size_t)argc) out=argv[++i];
        else if(!strcmp(argv[i],"--native-layouts")&&i+1<(size_t)argc) native_layouts=argv[++i];
        else if(!strcmp(argv[i],"--native-keys")&&i+1<(size_t)argc) native_keys=argv[++i];
        else if(!strcmp(argv[i],"--ref")&&i+1<(size_t)argc) {
            if(ref_count==IBMI_STORE_MAX_REFS) { fprintf(stderr,"too many --ref files\n"); return 2; }
            refs[ref_count++]=argv[++i];
        } else { usage(stderr); return 2; }
    }
    if(!dds||!out||(native_keys&&!native_layouts)) { usage(stderr); return 2; }
    if(ibmi_dds_parse(dds,refs,ref_count,&layout,err,sizeof(err))!=0) {
        fprintf(stderr,"ibmistore create: %s\n",err); return 1;
    }
    {
        const char *provenance = "dds-derived-provisional";
        int fields_match = 0, keys_match = 0;
        if (native_layouts) {
            fields_match = layout_matches_native_tsv(&layout, native_layouts);
            if (fields_match < 0) {
                fprintf(stderr,"ibmistore create: cannot read native layouts %s\n",native_layouts);
                return 1;
            }
        }
        if (native_keys) {
            keys_match = layout_matches_native_keys_tsv(&layout, native_keys);
            if (keys_match < 0) {
                fprintf(stderr,"ibmistore create: cannot read native keys %s\n",native_keys);
                return 1;
            }
        }
        if (fields_match) provenance = "native-verified-fields";
        if (fields_match && keys_match) provenance = "native-verified-layout";
        if(ibmi_store_create_with_provenance(&layout,out,provenance,err,sizeof(err))!=0) {
            fprintf(stderr,"ibmistore create: %s\n",err); return 1;
        }
    }
    printf("%s\t%zu\t%u\t",layout.name,layout.field_count,layout.record_length);
    for(i=0;i<layout.key_count;i++) {
        if(i) putchar(',');
        printf("%s%s",layout.fields[layout.keys[i].field_index].name,
               layout.keys[i].descending?" DESC":" ASC");
    }
    putchar('\n');
    return 0;
}
static int do_import(const char *store_path,const char *rows_path)
{
    IbmiStore *s=NULL;
    IbmiStoreStatus status;
    const IbmiStoreLayout *layout;
    uint8_t *rows=NULL;
    size_t count=0;
    char err[512];
    status=ibmi_store_open(store_path,IBMI_STORE_UPDATE,&s,err,sizeof(err));
    if(status!=IBMI_STORE_OK) { fprintf(stderr,"ibmistore import: %s (%s)\n",err,ibmi_store_status_name(status)); return 1; }
    layout=ibmi_store_layout(s);
    if(read_hex_rows(rows_path,layout->record_length,&rows,&count,err,sizeof(err))!=0) {
        fprintf(stderr,"ibmistore import: %s\n",err); ibmi_store_close(s); return 1;
    }
    status=ibmi_store_import_records(s,rows,count);
    free(rows);
    print_status("import",status);
    ibmi_store_close(s);
    return status==IBMI_STORE_OK?0:1;
}
static int do_session(const char *path,IbmiStoreMode initial_mode,const char *script)
{
    FILE *f=fopen(script,"r");
    char *line=NULL;
    size_t linecap=0;
    ssize_t got;
    unsigned line_no=0;
    int failed=0;
    IbmiStore *s=NULL;
    char err[512];
    IbmiStoreStatus status=ibmi_store_open(path,initial_mode,&s,err,sizeof(err));
    if(status!=IBMI_STORE_OK) {
        fprintf(stderr,"ibmistore session: %s (%s)\n",err,ibmi_store_status_name(status));
        if(f) fclose(f);
        return 1;
    }
    if(!f) { fprintf(stderr,"ibmistore session: %s\n",strerror(errno)); ibmi_store_close(s); return 1; }
    while((got=getline(&line,&linecap,f))>=0) {
        char *save=NULL,*op,*a,*b;
        line_no++;
        op=strtok_r(line," \t\r\n",&save);
        if(!op||op[0]=='#') continue;
        a=strtok_r(NULL," \t\r\n",&save);
        b=strtok_r(NULL," \t\r\n",&save);
        if(!strcmp(op,"open")) {
            IbmiStoreMode mode=initial_mode;
            if(a&&parse_mode(a,&mode)!=0) {
                fprintf(stderr,"script:%u: unknown mode %s\n",line_no,a); failed=1; continue;
            }
            if(s) ibmi_store_close(s);
            s=NULL; status=ibmi_store_open(path,mode,&s,err,sizeof(err));
            print_status("open",status);
            if(status!=IBMI_STORE_OK) { fprintf(stderr,"script:%u: %s\n",line_no,err); failed=1; }
            continue;
        }
        if(!strcmp(op,"close")) {
            status=ibmi_store_close(s); s=NULL; print_status(op,status); continue;
        }
        status=run_operation(s,op,a,b);
        if(!expected_status(status)) { failed=1; fprintf(stderr,"script:%u: operation failed with %s\n",line_no,ibmi_store_status_name(status)); }
    }
    free(line);
    if(ferror(f)) failed=1;
    fclose(f);
    if(s) ibmi_store_close(s);
    return failed;
}
int main(int argc,char **argv)
{
    const char *store_path=NULL,*hex_path=NULL,*key=NULL,*record=NULL,*script=NULL;
    size_t i;
    IbmiStoreMode mode=IBMI_STORE_INPUT;
    IbmiStore *s=NULL;
    IbmiStoreStatus status;
    char err[512];
    if(argc<2) { usage(stderr); return 2; }
    if(!strcmp(argv[1],"create")) return do_create(argc,argv);
    if(!strcmp(argv[1],"import")) {
        for(i=2;i<(size_t)argc;i++) {
            if(!strcmp(argv[i],"--store")&&i+1<(size_t)argc) store_path=argv[++i];
            else if(!strcmp(argv[i],"--hex")&&i+1<(size_t)argc) hex_path=argv[++i];
            else { usage(stderr); return 2; }
        }
        if(!store_path||!hex_path) { usage(stderr); return 2; }
        return do_import(store_path,hex_path);
    }
    if(!strcmp(argv[1],"dump")||!strcmp(argv[1],"verify")) {
        const char *cmd=argv[1];
        for(i=2;i<(size_t)argc;i++) {
            if(!strcmp(argv[i],"--store")&&i+1<(size_t)argc) store_path=argv[++i];
            else { usage(stderr); return 2; }
        }
        if(!store_path) { usage(stderr); return 2; }
        if(!strcmp(cmd,"verify")) {
            status=ibmi_store_verify(store_path,err,sizeof(err));
            if(status!=IBMI_STORE_OK) { fprintf(stderr,"verify: %s (%s)\n",err,ibmi_store_status_name(status)); return 1; }
            puts("verify status=ok"); return 0;
        }
        status=ibmi_store_open(store_path,IBMI_STORE_INPUT,&s,err,sizeof(err));
        if(status!=IBMI_STORE_OK) { fprintf(stderr,"dump: %s\n",err); return 1; }
        status=ibmi_store_dump(s,STDOUT_FILENO);
        ibmi_store_close(s); return status==IBMI_STORE_OK?0:1;
    }
    if(!strcmp(argv[1],"session")) {
        for(i=2;i<(size_t)argc;i++) {
            if(!strcmp(argv[i],"--store")&&i+1<(size_t)argc) store_path=argv[++i];
            else if(!strcmp(argv[i],"--script")&&i+1<(size_t)argc) script=argv[++i];
            else if(!strcmp(argv[i],"--mode")&&i+1<(size_t)argc) {
                if(parse_mode(argv[++i],&mode)!=0) { usage(stderr); return 2; }
            } else { usage(stderr); return 2; }
        }
        if(!store_path||!script) { usage(stderr); return 2; }
        return do_session(store_path,mode,script);
    }
    for(i=2;i<(size_t)argc;i++) {
        if(!strcmp(argv[i],"--store")&&i+1<(size_t)argc) store_path=argv[++i];
        else if(!strcmp(argv[i],"--mode")&&i+1<(size_t)argc) {
            if(parse_mode(argv[++i],&mode)!=0) { usage(stderr); return 2; }
        } else if(!strcmp(argv[i],"--key")&&i+1<(size_t)argc) key=argv[++i];
        else if(!strcmp(argv[i],"--record")&&i+1<(size_t)argc) record=argv[++i];
        else { usage(stderr); return 2; }
    }
    if(!store_path) { usage(stderr); return 2; }
    if(!strcmp(argv[1],"write")||!strcmp(argv[1],"update")||!strcmp(argv[1],"delete"))
        mode=IBMI_STORE_UPDATE;
    status=ibmi_store_open(store_path,mode,&s,err,sizeof(err));
    if(status!=IBMI_STORE_OK) { fprintf(stderr,"%s: %s (%s)\n",argv[1],err,ibmi_store_status_name(status)); return 1; }
    status=run_operation(s,argv[1],!strcmp(argv[1],"write")?record:key,record);
    if(!strcmp(argv[1],"open")) status=IBMI_STORE_OK;
    if(strcmp(argv[1],"close")) ibmi_store_close(s);
    return expected_status(status)?0:1;
}
