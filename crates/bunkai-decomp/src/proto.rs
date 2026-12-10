//! Prototypes of well-known C library and Windows API functions.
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
double atof(const char *)
double strtod(const char *, char **)
ssize_t getline(char **, size_t *, FILE *)
ssize_t getdelim(char **, size_t *, int, FILE *)
int getopt(int, char **, const char *)
int stat(const char *, void *)
int lstat(const char *, void *)
int fstat(int, void *)
int mkdir(const char *, unsigned)
int rmdir(const char *)
DIR *opendir(const char *)
void *readdir(DIR *)
int closedir(DIR *)
void *mmap(void *, size_t, int, int, int, off_t)
int munmap(void *, size_t)
int mprotect(void *, size_t, int)
int waitpid(int, int *, int)
int execve(const char *, char **, char **)
int execv(const char *, char **)
int execvp(const char *, char **)
void *dlopen(const char *, int)
void *dlsym(void *, const char *)
int dlclose(void *)
int pthread_create(unsigned long *, const void *, void *, void *)
int pthread_join(unsigned long, void **)
int pthread_mutex_lock(void *)
int pthread_mutex_unlock(void *)
char *setlocale(int, const char *)
void longjmp(void *, int)
// C runtime of Windows, and its wide strings
size_t wcslen(const wchar_t *)
size_t wcsnlen(const wchar_t *, size_t)
wchar_t *wcschr(const wchar_t *, int)
wchar_t *wcsrchr(const wchar_t *, int)
wchar_t *wcsstr(const wchar_t *, const wchar_t *)
wchar_t *wcspbrk(const wchar_t *, const wchar_t *)
wchar_t *wcstok(wchar_t *, const wchar_t *, wchar_t **)
size_t wcsspn(const wchar_t *, const wchar_t *)
size_t wcscspn(const wchar_t *, const wchar_t *)
int wcscmp(const wchar_t *, const wchar_t *)
int wcsncmp(const wchar_t *, const wchar_t *, size_t)
int _wcsicmp(const wchar_t *, const wchar_t *)
int _wcsnicmp(const wchar_t *, const wchar_t *, size_t)
wchar_t *_wcsupr(wchar_t *)
long wcstol(const wchar_t *, wchar_t **, int)
unsigned long wcstoul(const wchar_t *, wchar_t **, int)
double wcstod(const wchar_t *, wchar_t **)
int towupper(int)
int towlower(int)
int iswspace(int)
int iswdigit(int)
int iswalpha(int)
int iswxdigit(int)
int _memicmp(const void *, const void *, size_t)
wchar_t *_wgetenv(const wchar_t *)
int *_errno()
intptr_t _get_osfhandle(int)
int _open_osfhandle(intptr_t, int)
int _fileno(FILE *)
int _getch()
int _setmode(int, int)
int _close(int)
int _dup(int)
int _dup2(int, int)
long _tell(int)
void _cexit()
// kernel32
DWORD GetLastError()
void SetLastError(DWORD)
BOOL CloseHandle(HANDLE)
HANDLE GetStdHandle(DWORD)
HANDLE GetProcessHeap()
void *HeapAlloc(HANDLE, DWORD, size_t)
void *HeapReAlloc(HANDLE, DWORD, void *, size_t)
BOOL HeapFree(HANDLE, DWORD, void *)
size_t HeapSize(HANDLE, DWORD, const void *)
BOOL HeapSetInformation(HANDLE, int, void *, size_t)
HLOCAL LocalAlloc(UINT, size_t)
HLOCAL LocalReAlloc(HLOCAL, size_t, UINT)
HLOCAL LocalFree(HLOCAL)
void *LocalLock(HLOCAL)
BOOL LocalUnlock(HLOCAL)
size_t LocalSize(HLOCAL)
HGLOBAL GlobalAlloc(UINT, size_t)
HGLOBAL GlobalFree(HGLOBAL)
void *GlobalLock(HGLOBAL)
BOOL GlobalUnlock(HGLOBAL)
void *VirtualAlloc(void *, size_t, DWORD, DWORD)
BOOL VirtualFree(void *, size_t, DWORD)
BOOL VirtualProtect(void *, size_t, DWORD, DWORD *)
size_t VirtualQuery(const void *, void *, size_t)
int lstrlenW(const wchar_t *)
int lstrlenA(const char *)
int lstrcmpW(const wchar_t *, const wchar_t *)
int lstrcmpiW(const wchar_t *, const wchar_t *)
int MultiByteToWideChar(UINT, DWORD, const char *, int, wchar_t *, int)
int WideCharToMultiByte(UINT, DWORD, const wchar_t *, int, char *, int, const char *, BOOL *)
HANDLE CreateFileW(const wchar_t *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)
HANDLE CreateFileA(const char *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE)
BOOL ReadFile(HANDLE, void *, DWORD, DWORD *, void *)
BOOL WriteFile(HANDLE, const void *, DWORD, DWORD *, void *)
BOOL FlushFileBuffers(HANDLE)
DWORD SetFilePointer(HANDLE, LONG, LONG *, DWORD)
DWORD GetFileType(HANDLE)
DWORD GetFileAttributesW(const wchar_t *)
BOOL DeleteFileW(const wchar_t *)
BOOL CreateDirectoryW(const wchar_t *, void *)
HANDLE FindFirstFileW(const wchar_t *, void *)
BOOL FindNextFileW(HANDLE, void *)
BOOL FindClose(HANDLE)
DWORD GetFullPathNameW(const wchar_t *, DWORD, wchar_t *, wchar_t **)
DWORD GetLongPathNameW(const wchar_t *, wchar_t *, DWORD)
DWORD GetCurrentDirectoryW(DWORD, wchar_t *)
BOOL SetCurrentDirectoryW(const wchar_t *)
DWORD GetEnvironmentVariableW(const wchar_t *, wchar_t *, DWORD)
BOOL SetEnvironmentVariableW(const wchar_t *, const wchar_t *)
DWORD ExpandEnvironmentStringsW(const wchar_t *, wchar_t *, DWORD)
wchar_t *GetEnvironmentStringsW()
BOOL FreeEnvironmentStringsW(wchar_t *)
UINT GetDriveTypeW(const wchar_t *)
wchar_t *GetCommandLineW()
HMODULE GetModuleHandleW(const wchar_t *)
HMODULE GetModuleHandleA(const char *)
BOOL GetModuleHandleExW(DWORD, const wchar_t *, HMODULE *)
DWORD GetModuleFileNameW(HMODULE, wchar_t *, DWORD)
HMODULE LoadLibraryW(const wchar_t *)
HMODULE LoadLibraryExW(const wchar_t *, HANDLE, DWORD)
BOOL FreeLibrary(HMODULE)
void *GetProcAddress(HMODULE, const char *)
HANDLE GetCurrentProcess()
DWORD GetCurrentProcessId()
DWORD GetCurrentThreadId()
BOOL TerminateProcess(HANDLE, UINT)
void ExitProcess(UINT)
BOOL GetExitCodeProcess(HANDLE, DWORD *)
DWORD WaitForSingleObject(HANDLE, DWORD)
BOOL CreateProcessW(const wchar_t *, wchar_t *, void *, void *, BOOL, DWORD, void *, const wchar_t *, void *, void *)
void Sleep(DWORD)
DWORD GetTickCount()
BOOL QueryPerformanceCounter(long long *)
void GetSystemTimeAsFileTime(void *)
void GetSystemTime(void *)
void GetLocalTime(void *)
BOOL IsDebuggerPresent()
BOOL IsProcessorFeaturePresent(DWORD)
void OutputDebugStringW(const wchar_t *)
void InitializeCriticalSection(void *)
void EnterCriticalSection(void *)
void LeaveCriticalSection(void *)
void AcquireSRWLockExclusive(void *)
void ReleaseSRWLockExclusive(void *)
void AcquireSRWLockShared(void *)
void ReleaseSRWLockShared(void *)
UINT SetErrorMode(UINT)
BOOL GetConsoleMode(HANDLE, DWORD *)
BOOL SetConsoleMode(HANDLE, DWORD)
BOOL WriteConsoleW(HANDLE, const void *, DWORD, DWORD *, void *)
BOOL ReadConsoleW(HANDLE, void *, DWORD, DWORD *, void *)
BOOL GetConsoleScreenBufferInfo(HANDLE, void *)
DWORD GetConsoleTitleW(wchar_t *, DWORD)
BOOL SetConsoleTitleW(const wchar_t *)
UINT GetConsoleOutputCP()
BOOL FlushConsoleInputBuffer(HANDLE)
BOOL GetCPInfo(UINT, void *)
DWORD FormatMessageW(DWORD, const void *, DWORD, DWORD, wchar_t *, DWORD, void *)
int GetLocaleInfoW(DWORD, DWORD, wchar_t *, int)
int GetDateFormatW(DWORD, DWORD, const void *, const wchar_t *, wchar_t *, int)
int GetTimeFormatW(DWORD, DWORD, const void *, const wchar_t *, wchar_t *, int)
DWORD GetThreadLocale()
int MulDiv(int, int, int)
// advapi32, ole32
LONG RegOpenKeyExW(HKEY, const wchar_t *, DWORD, DWORD, HKEY *)
LONG RegQueryValueExW(HKEY, const wchar_t *, DWORD *, DWORD *, void *, DWORD *)
LONG RegSetValueExW(HKEY, const wchar_t *, DWORD, DWORD, const void *, DWORD)
LONG RegCreateKeyExW(HKEY, const wchar_t *, DWORD, wchar_t *, DWORD, DWORD, void *, HKEY *, DWORD *)
LONG RegGetValueW(HKEY, const wchar_t *, const wchar_t *, DWORD, DWORD *, void *, DWORD *)
LONG RegCloseKey(HKEY)
BOOL OpenProcessToken(HANDLE, DWORD, HANDLE *)
void *CoTaskMemAlloc(size_t)
void CoTaskMemFree(void *)
HRESULT CoInitializeEx(void *, DWORD)
void CoUninitialize()
HRESULT CoCreateInstance(const void *, void *, DWORD, const void *, void **)
HRESULT CoCreateGuid(void *)
// user32, gdi32
LRESULT SendMessageW(HWND, UINT, WPARAM, LPARAM)
BOOL PostMessageW(HWND, UINT, WPARAM, LPARAM)
LRESULT DefWindowProcW(HWND, UINT, WPARAM, LPARAM)
int MessageBoxW(HWND, const wchar_t *, const wchar_t *, UINT)
HWND CreateWindowExW(DWORD, const wchar_t *, const wchar_t *, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, void *)
BOOL DestroyWindow(HWND)
BOOL ShowWindow(HWND, int)
BOOL UpdateWindow(HWND)
BOOL EnableWindow(HWND, BOOL)
HWND SetFocus(HWND)
HWND GetFocus()
HWND GetForegroundWindow()
BOOL IsWindow(HWND)
BOOL IsIconic(HWND)
BOOL MoveWindow(HWND, int, int, int, int, BOOL)
BOOL SetWindowPos(HWND, HWND, int, int, int, int, UINT)
BOOL GetClientRect(HWND, void *)
LONG GetWindowLongW(HWND, int)
LONG SetWindowLongW(HWND, int, LONG)
BOOL SetWindowTextW(HWND, const wchar_t *)
int GetWindowTextW(HWND, wchar_t *, int)
int GetWindowTextLengthW(HWND)
BOOL SetDlgItemTextW(HWND, int, const wchar_t *)
UINT GetDlgItemTextW(HWND, int, wchar_t *, int)
HCURSOR SetCursor(HCURSOR)
HCURSOR LoadCursorW(HINSTANCE, const wchar_t *)
HICON LoadIconW(HINSTANCE, const wchar_t *)
int LoadStringW(HINSTANCE, UINT, wchar_t *, int)
BOOL GetMessageW(void *, HWND, UINT, UINT)
BOOL TranslateMessage(const void *)
LRESULT DispatchMessageW(const void *)
void PostQuitMessage(int)
HMENU GetMenu(HWND)
HMENU GetSubMenu(HMENU, int)
BOOL EnableMenuItem(HMENU, UINT, UINT)
DWORD CheckMenuItem(HMENU, UINT, UINT)
HDC GetDC(HWND)
int ReleaseDC(HWND, HDC)
HGDIOBJ SelectObject(HDC, HGDIOBJ)
BOOL DeleteObject(HGDIOBJ)
BOOL DeleteDC(HDC)
HDC CreateCompatibleDC(HDC)
int GetDeviceCaps(HDC, int)
BOOL TextOutW(HDC, int, int, const wchar_t *, int)
wchar_t *CharUpperW(wchar_t *)
wchar_t *CharNextW(const wchar_t *)
// shlwapi
BOOL PathFileExistsW(const wchar_t *)
wchar_t *PathFindExtensionW(const wchar_t *)
BOOL StrTrimW(wchar_t *, const wchar_t *)
";

type Raw = (&'static str, Vec<&'static str>, bool);

fn table() -> &'static HashMap<&'static str, Raw> {
    static T: OnceLock<HashMap<&'static str, Raw>> = OnceLock::new();
    T.get_or_init(|| {
        let mut m = HashMap::new();
        let decls = DECLS.lines().map(str::trim);
        for line in decls.filter(|l| !l.is_empty() && !l.starts_with("//")) {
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
        "int" => Ty::Int(m.int),
        "long" => Ty::Int(m.long),
        "long long" => Ty::Int(m.long_long),
        "unsigned" | "unsigned int" => Ty::UInt(m.int),
        "unsigned long" => Ty::UInt(m.long),
        "unsigned long long" => Ty::UInt(m.long_long),
        // Windows type names (`DWORD`, `HANDLE`) say more than their widths, and are kept
        other => Ty::Other(other.to_string()),
    }
}

/// The prototype of a library function, with integer types of the given data model.
pub fn lookup(name: &str, m: &DataModel) -> Option<Proto> {
    // the Universal CRT exports `free` to applications as `_o_free`
    let name = name.strip_prefix("_o_").unwrap_or(name);
    let (ret, params, variadic) = table().get(name)?;
    Some(Proto {
        ret: resolve(ret, m),
        params: params.iter().map(|p| resolve(p, m)).collect(),
        variadic: *variadic,
    })
}

/// Windows handles: pointers whose spelling does not say so.
const HANDLES: [&str; 12] = [
    "HANDLE",
    "HWND",
    "HDC",
    "HKEY",
    "HMENU",
    "HMODULE",
    "HINSTANCE",
    "HGDIOBJ",
    "HCURSOR",
    "HICON",
    "HGLOBAL",
    "HLOCAL",
];

/// Is this a pointer type (`char *`, `FILE *`, `void *`, `HANDLE`)?
pub fn is_pointer(t: &Ty) -> bool {
    matches!(t, Ty::Ptr)
        || matches!(t, Ty::Other(s) if s.ends_with('*') || HANDLES.contains(&s.as_str()))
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
        "wchar_t" => Some(m.wchar as u64),
        "DWORD" | "UINT" | "LONG" | "BOOL" => Some(4),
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
        assert!(table().len() > 350);
    }

    #[test]
    fn windows_api() {
        let m = DataModel::LLP64;
        let p = lookup("CreateFileW", &m).unwrap();
        assert_eq!(p.ret, Ty::Other("HANDLE".into()));
        assert_eq!(p.params.len(), 7);
        assert!(is_pointer(&p.ret));
        assert!(!is_pointer(&lookup("GetLastError", &m).unwrap().ret));
        assert_eq!(lookup("_o_free", &m), lookup("free", &m));
        assert!(lookup("_o__wcsicmp", &m).is_some());
        assert_eq!(
            pointee_size(&Ty::Other("const wchar_t *".into()), &m),
            Some(2)
        );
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
