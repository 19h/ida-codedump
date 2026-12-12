// Build as a relocatable object to retain unresolved direct calls.
extern int consume(const void *);
extern int transform(int);
extern int choose(int (*fn)(int), int value);
extern const char remote[];

const char message[] = "simple diagnostic";
const char alternative[] = "alternative";
char scratch[128];
volatile int flags;
int (*handler)(int);
int *cursor;

int select_message(int i) {
    const char *volatile p;
    if (i)
        p = message;
    else
        p = alternative;
    return consume(p);
}

int pass_message(void) { return consume(message); }
int pass_remote(void) { return consume(remote); }
int pass_buffer(void) { return consume(scratch); }
int pass_scalar(void) { return consume((const void *)&flags); }
int pass_handler(int i) { return choose(transform, i); }
int call_direct(int i) { return transform(i); }
int call_indirect(int i) { return handler(i); }
int read_scalar(void) { return flags; }
void write_buffer(int i, int n) { scratch[i] = n; }
int read_buffer(int i) { return scratch[i]; }
void write_cursor(int i, int n) { cursor[i] = n; }
void change_cursor(int n) { *cursor++ = n; }
int *get_pointer(void) { return cursor; }
int *get_array(void) { return (int *)scratch; }
