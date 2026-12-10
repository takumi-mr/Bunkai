//! Prototypes of well-known C library functions.
//!
//! A call to `strlen` tells more than the machine code does: its argument is a
//! `const char *`, it takes one argument, and it returns a `size_t`. The table
//! is plain C declarations; integer types are resolved with the target's
//! [`DataModel`] (`int` is 32 bits nearly everywhere, `long` is not).

use crate::ast::Ty;
use crate::datamodel::DataModel;
use std::collections::HashMap;
use std::sync::OnceLock;

/// A function's argument and result types.
#[derive(Debug, Clone, PartialEq)]
pub struct Proto {
    pub ret: Ty,
    pub params: Vec<Ty>,
    /// takes more arguments than listed (`printf`, `open`)
    pub variadic: bool,
}

const DECLS: &str = "
size_t strlen(const char *)
size_t strnlen(const char *, size_t)
int strcmp(const char *, const char *)
int strncmp(const char *, const char *, size_t)
int strcasecmp(const char *, const char *)
int strncasecmp(const char *, const char *, size_t)
int strcoll(const char *, const char *)
char *strcpy(char *, const char *)
char *strncpy(char *, const char *, size_t)
char *stpcpy(char *, const char *)
char *strcat(char *, const char *)
char *strncat(char *, const char *, size_t)
char *strchr(const char *, int)
char *strrchr(const char *, int)
char *strstr(const char *, const char *)
char *strpbrk(const char *, const char *)
char *strdup(const char *)
char *strndup(const char *, size_t)
char *strtok(char *, const char *)
char *strerror(int)
size_t strspn(const char *, const char *)
size_t strcspn(const char *, const char *)
void *memcpy(void *, const void *, size_t)
void *memmove(void *, const void *, size_t)
void *memset(void *, int, size_t)
void *memchr(const void *, int, size_t)
int memcmp(const void *, const void *, size_t)
void *malloc(size_t)
void *calloc(size_t, size_t)
void *realloc(void *, size_t)
void free(void *)
void exit(int)
void _exit(int)
void abort()
int atexit(void *)
int atoi(const char *)
long atol(const char *)
long strtol(const char *, char **, int)
unsigned long strtoul(const char *, char **, int)
long long strtoll(const char *, char **, int)
unsigned long long strtoull(const char *, char **, int)
char *getenv(const char *)
int setenv(const char *, const char *, int)
int unsetenv(const char *)
int system(const char *)
int rand()
void srand(unsigned)
int abs(int)
long labs(long)
void qsort(void *, size_t, size_t, void *)
int puts(const char *)
int putchar(int)
int getchar()
int fputs(const char *, FILE *)
int fputc(int, FILE *)
int putc(int, FILE *)
int fgetc(FILE *)
int getc(FILE *)
char *fgets(char *, int, FILE *)
FILE *fopen(const char *, const char *)
FILE *fdopen(int, const char *)
FILE *popen(const char *, const char *)
int fclose(FILE *)
int pclose(FILE *)
size_t fread(void *, size_t, size_t, FILE *)
size_t fwrite(const void *, size_t, size_t, FILE *)
int fflush(FILE *)
int fseek(FILE *, long, int)
long ftell(FILE *)
void rewind(FILE *)
int feof(FILE *)
int ferror(FILE *)
int fileno(FILE *)
int remove(const char *)
int rename(const char *, const char *)
void perror(const char *)
int setvbuf(FILE *, char *, int, size_t)
int sscanf(const char *, const char *, ...)
int scanf(const char *, ...)
int fscanf(FILE *, const char *, ...)
ssize_t read(int, void *, size_t)
ssize_t write(int, const void *, size_t)
int open(const char *, int, ...)
int close(int)
off_t lseek(int, off_t, int)
int access(const char *, int)
int unlink(const char *)
int chdir(const char *)
char *getcwd(char *, size_t)
int dup(int)
int dup2(int, int)
int pipe(int *)
int isatty(int)
int getpid()
int getppid()
unsigned getuid()
unsigned geteuid()
int fork()
unsigned sleep(unsigned)
int usleep(unsigned)
int kill(int, int)
int toupper(int)
int tolower(int)
int isdigit(int)
int isalpha(int)
int isalnum(int)
int isspace(int)
int isupper(int)
int islower(int)
int isprint(int)
int ispunct(int)
int isxdigit(int)
time_t time(time_t *)
clock_t clock()
int *__errno_location()
void __stack_chk_fail()
void __assert_fail(const char *, const char *, unsigned, const char *)
int __cxa_atexit(void *, void *, void *)
void *signal(int, void *)
int socket(int, int, int)
int connect(int, const void *, unsigned)
int bind(int, const void *, unsigned)
int listen(int, int)
int accept(int, void *, void *)
ssize_t send(int, const void *, size_t, int)
ssize_t recv(int, void *, size_t, int)
";

type Raw = (&'static str, Vec<&'static str>, bool);

fn table() -> &'static HashMap<&'static str, Raw> {
    static T: OnceLock<HashMap<&'static str, Raw>> = OnceLock::new();
    T.get_or_init(|| {
        let mut m = HashMap::new();
        for line in DECLS.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let Some(open) = line.find('(') else { continue };
            let head = &line[..open];
            // the name is the last identifier of the head; the rest (stars included) is the result type
            let cut = head
                .rfind(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .map_or(0, |i| i + 1);
            let (ret, name) = (head[..cut].trim(), &head[cut..]);
            // a `*` glued to the name belongs to the type
            let inner = line[open + 1..].trim_end_matches(')');
            let mut params: Vec<&str> = inner
                .split(',')
                .map(str::trim)
                .filter(|p| !p.is_empty())
                .collect();
            let variadic = params.last() == Some(&"...");
            if variadic {
                params.pop();
            }
            m.insert(name, (ret, params, variadic));
        }
        m
    })
}

/// A type written in C, as the table spells it.
fn resolve(t: &str, m: &DataModel) -> Ty {
    let t = t.trim();
    if t.ends_with('*') {
        let norm = t.replace("* *", "**");
        return if norm == "void *" || norm == "const void *" {
            Ty::Ptr
        } else {
            Ty::Other(norm)
        };
    }
    match t {
        "void" => Ty::Void,
        "char" => Ty::Int(8),
        "short" => Ty::Int(m.short),
        "int" | "unsigned" | "unsigned int" => Ty::Int(m.int),
        "long" | "unsigned long" => Ty::Int(m.long),
        "long long" | "unsigned long long" => Ty::Int(m.long_long),
        other => Ty::Other(other.to_string()),
    }
}

/// The prototype of a library function, with integer types of the given data model.
pub fn lookup(name: &str, m: &DataModel) -> Option<Proto> {
    let (ret, params, variadic) = table().get(name)?;
    Some(Proto {
        ret: resolve(ret, m),
        params: params.iter().map(|p| resolve(p, m)).collect(),
        variadic: *variadic,
    })
}

/// Is this a pointer type (`char *`, `FILE *`, `void *`)?
pub fn is_pointer(t: &Ty) -> bool {
    matches!(t, Ty::Ptr) || matches!(t, Ty::Other(s) if s.ends_with('*'))
}

/// Size in bytes of what a pointer type points to, when it is known (`char *` → 1,
/// `char **` → pointer size); `None` for `void *` and opaque types.
pub fn pointee_size(t: &Ty, m: &DataModel) -> Option<u64> {
    let Ty::Other(s) = t else { return None };
    let s = s.strip_suffix('*')?.trim_end();
    if s.ends_with('*') {
        return Some(m.pointer as u64 / 8);
    }
    match s.trim_start_matches("const ") {
        "char" | "unsigned char" | "signed char" => Some(1),
        "short" | "unsigned short" => Some(m.short as u64 / 8),
        "int" | "unsigned" | "unsigned int" => Some(m.int as u64 / 8),
        "long" | "unsigned long" => Some(m.long as u64 / 8),
        "size_t" | "ssize_t" | "off_t" | "time_t" => Some(m.pointer as u64 / 8),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_declarations() {
        let m = DataModel::LP64;
        let p = lookup("strlen", &m).unwrap();
        assert_eq!(p.ret, Ty::Other("size_t".into()));
        assert_eq!(p.params, vec![Ty::Other("const char *".into())]);
        let p = lookup("strtol", &m).unwrap();
        assert_eq!(p.ret, Ty::Int(64));
        assert_eq!(p.params[1], Ty::Other("char **".into()));
        assert_eq!(lookup("free", &m).unwrap().params, vec![Ty::Ptr]);
        assert!(lookup("open", &m).unwrap().variadic);
        assert_eq!(lookup("abort", &m).unwrap().params.len(), 0);
        assert!(lookup("not_a_libc_function", &m).is_none());
    }

    #[test]
    fn long_follows_the_model() {
        assert_eq!(lookup("atol", &DataModel::LP64).unwrap().ret, Ty::Int(64));
        assert_eq!(lookup("atol", &DataModel::LLP64).unwrap().ret, Ty::Int(32));
    }

    #[test]
    fn every_declaration_parses() {
        for (name, (ret, params, _)) in table() {
            assert!(!ret.is_empty(), "{name}");
            assert!(
                params.iter().all(|p| !p.is_empty() && *p != "..."),
                "{name}"
            );
        }
        assert!(table().len() > 120);
    }

    #[test]
    fn pointee() {
        let m = DataModel::LP64;
        let t = |s: &str| Ty::Other(s.into());
        assert_eq!(pointee_size(&t("const char *"), &m), Some(1));
        assert_eq!(pointee_size(&t("char **"), &m), Some(8));
        assert_eq!(pointee_size(&t("int *"), &m), Some(4));
        assert_eq!(pointee_size(&Ty::Ptr, &m), None);
        assert_eq!(pointee_size(&t("FILE *"), &m), None);
    }
}
