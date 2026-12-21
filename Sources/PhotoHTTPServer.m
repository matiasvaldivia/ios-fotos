#import "PhotoHTTPServer.h"
#import <UIKit/UIKit.h>
#import <Photos/Photos.h>
#import <AVFoundation/AVFoundation.h>
#import <Security/Security.h>
#import <sys/socket.h>
#import <sys/stat.h>
#import <netinet/in.h>
#import <arpa/inet.h>
#import <net/if.h>
#import <ifaddrs.h>
#import <fcntl.h>
#import <unistd.h>
#import <signal.h>
#import <errno.h>
#import <stdlib.h>

static const void *kServerQueueSpecificKey = &kServerQueueSpecificKey;
static const NSUInteger kMaxActiveSessions = 64;
static const NSTimeInterval kSessionTTLSeconds = 7.0 * 24.0 * 3600.0;
static const NSUInteger kAuthMaxFailures = 5;
static const NSTimeInterval kAuthWindowSeconds = 60.0;
static const NSTimeInterval kAuthLockoutSeconds = 60.0;
static const NSUInteger kAuthMaxTrackedIPs = 128;
static const uint64_t kMaxInMemoryBodyBytes = 2ULL * 1024ULL * 1024ULL;
static const uint64_t kUploadMinFreeHeadroomBytes = 50ULL * 1024ULL * 1024ULL;
static const NSUInteger kMaxQueuedConnections = 64;

@interface PhotoHTTPServer ()
@property (nonatomic, assign) int listenFD;
@property (nonatomic, strong) dispatch_source_t acceptSource;
@property (nonatomic, strong) dispatch_semaphore_t acceptCloseSem;
@property (nonatomic, strong) dispatch_queue_t serverQueue;
@property (nonatomic, strong) NSOperationQueue *workerQueue;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSDate *> *sessions;
@property (nonatomic, strong) NSMutableDictionary<NSString *, NSMutableDictionary *> *authFailures;
@property (atomic, assign, readwrite) BOOL isRunning;
@end

#pragma mark - Security & Helper Functions

static BOOL ConstantTimeEqualStrings(NSString *a, NSString *b) {
    NSData *da = [(a ?: @"") dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    NSData *db = [(b ?: @"") dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    const uint8_t *ba = (const uint8_t *)da.bytes;
    const uint8_t *bb = (const uint8_t *)db.bytes;
    size_t la = da.length;
    size_t lb = db.length;
    size_t maxLen = (la > lb) ? la : lb;
    volatile uint8_t diff = (la == lb) ? 0 : 1;
    for (size_t i = 0; i < maxLen; i++) {
        uint8_t ca = (i < la) ? ba[i] : 0;
        uint8_t cb = (i < lb) ? bb[i] : 0;
        diff |= (uint8_t)(ca ^ cb);
    }
    return diff == 0;
}

static NSString *GenerateSessionToken(void) {
    uint8_t bytes[32];
    if (SecRandomCopyBytes(kSecRandomDefault, sizeof(bytes), bytes) == errSecSuccess) {
        static const char hex[] = "0123456789abcdef";
        char out[65];
        for (size_t i = 0; i < sizeof(bytes); i++) {
            out[i * 2] = hex[(bytes[i] >> 4) & 0x0F];
            out[i * 2 + 1] = hex[bytes[i] & 0x0F];
        }
        out[64] = '\0';
        return [NSString stringWithUTF8String:out];
    }
    NSString *u1 = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    NSString *u2 = [[[NSUUID UUID] UUIDString] stringByReplacingOccurrencesOfString:@"-" withString:@""];
    return [[u1 stringByAppendingString:u2] lowercaseString];
}

static NSString *SanitizeHeaderValue(NSString *val) {
    if (![val isKindOfClass:[NSString class]]) return @"";
    NSString *s = [val stringByReplacingOccurrencesOfString:@"\r" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"\n" withString:@""];
    s = [s stringByReplacingOccurrencesOfString:@"\0" withString:@""];
    return s;
}

static NSString *SanitizeFilename(id rawName) {
    if (![rawName isKindOfClass:[NSString class]]) return @"archivo";
    NSString *name = (NSString *)rawName;
    if (name.length == 0) return @"archivo";

    NSString *base = [name lastPathComponent];
    NSMutableString *clean = [NSMutableString stringWithCapacity:base.length];
    for (NSUInteger i = 0; i < base.length; i++) {
        unichar c = [base characterAtIndex:i];
        if (c <= 0x1F || c == 0x7F) continue;
        if (c == '/' || c == '\\' || c == ':' || c == '"' || c == '?' || c == '*' || c == '<' || c == '>' || c == '|') {
            [clean appendString:@"_"];
        } else {
            [clean appendFormat:@"%C", c];
        }
    }

    NSString *s = clean;
    while ([s containsString:@".."]) {
        s = [s stringByReplacingOccurrencesOfString:@".." withString:@"_"];
    }
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    while ([s hasPrefix:@"."]) {
        s = [s substringFromIndex:1];
    }
    s = [s stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];

    if (s.length > 200) {
        NSString *ext = [s pathExtension];
        if (ext.length > 0 && ext.length <= 16) {
            NSString *stem = [[s stringByDeletingPathExtension] substringToIndex:MIN(180u, [s stringByDeletingPathExtension].length)];
            s = [stem stringByAppendingPathExtension:ext];
        } else {
            s = [s substringToIndex:200];
        }
    }

    if (s.length == 0 || [s isEqualToString:@"."] || [s isEqualToString:@".."]) {
        return @"archivo";
    }
    return s;
}

static NSString *ContentDispositionAttachmentHeader(NSString *filename) {
    NSString *safe = SanitizeFilename(filename);
    NSMutableString *ascii = [NSMutableString stringWithCapacity:safe.length];
    for (NSUInteger i = 0; i < safe.length; i++) {
        unichar c = [safe characterAtIndex:i];
        if (c >= 0x20 && c <= 0x7E && c != '"' && c != '\\' && c != '/' && c != ';' && c != '%') {
            [ascii appendFormat:@"%C", c];
        } else {
            [ascii appendString:@"_"];
        }
    }
    if (ascii.length == 0) [ascii setString:@"archivo"];

    NSData *utf8 = [safe dataUsingEncoding:NSUTF8StringEncoding] ?: [NSData data];
    const uint8_t *bytes = (const uint8_t *)utf8.bytes;
    NSMutableString *rfc5987 = [NSMutableString stringWithCapacity:utf8.length * 3];
    for (NSUInteger i = 0; i < utf8.length; i++) {
        uint8_t b = bytes[i];
        BOOL isAttrChar = ((b >= 'A' && b <= 'Z') ||
                           (b >= 'a' && b <= 'z') ||
                           (b >= '0' && b <= '9') ||
                           b == '-' || b == '.' || b == '_' || b == '~');
        if (isAttrChar) {
            [rfc5987 appendFormat:@"%c", (char)b];
        } else {
            [rfc5987 appendFormat:@"%%%02X", (unsigned int)b];
        }
    }
    return [NSString stringWithFormat:@"attachment; filename=\"%@\"; filename*=UTF-8''%@", ascii, rfc5987];
}

static NSString *SafeDocPathForExistingName(id rawName) {
    if (![rawName isKindOfClass:[NSString class]]) return nil;
    NSString *name = (NSString *)rawName;
    if (name.length == 0 || name.length > 255) return nil;
    if ([name hasPrefix:@"."]) return nil;
    if ([name containsString:@"/"] || [name containsString:@"\\"] || [name containsString:@".."]) return nil;
    for (NSUInteger i = 0; i < name.length; i++) {
        unichar c = [name characterAtIndex:i];
        if (c <= 0x1F || c == 0x7F) return nil;
    }

    NSString *docsDir = [[PhotoHTTPServer documentsDirectory] stringByResolvingSymlinksInPath];
    NSString *docsPrefix = [docsDir hasSuffix:@"/"] ? docsDir : [docsDir stringByAppendingString:@"/"];
    NSString *candidate = [[docsDir stringByAppendingPathComponent:name] stringByStandardizingPath];
    if (![candidate hasPrefix:docsPrefix]) return nil;

    NSString *resolved = [candidate stringByResolvingSymlinksInPath];
    if (![resolved hasPrefix:docsPrefix]) return nil;
    return resolved;
}

static NSString *SafeDocDestPathForName(NSString *sanitizedName) {
    if (sanitizedName.length == 0 || [sanitizedName hasPrefix:@"."]) return nil;
    if ([sanitizedName containsString:@"/"] || [sanitizedName containsString:@"\\"] || [sanitizedName containsString:@".."]) return nil;
    NSString *docsDir = [[PhotoHTTPServer documentsDirectory] stringByResolvingSymlinksInPath];
    NSString *docsPrefix = [docsDir hasSuffix:@"/"] ? docsDir : [docsDir stringByAppendingString:@"/"];
    NSString *candidate = [[docsDir stringByAppendingPathComponent:sanitizedName] stringByStandardizingPath];
    if (![candidate hasPrefix:docsPrefix]) return nil;
    return candidate;
}

static BOOL IsActiveContentFilename(NSString *name) {
    NSString *ext = [[name pathExtension] lowercaseString];
    return [ext isEqualToString:@"html"] ||
           [ext isEqualToString:@"htm"] ||
           [ext isEqualToString:@"xhtml"] ||
           [ext isEqualToString:@"svg"] ||
           [ext isEqualToString:@"svgz"] ||
           [ext isEqualToString:@"xml"] ||
           [ext isEqualToString:@"js"] ||
           [ext isEqualToString:@"mjs"] ||
           [ext isEqualToString:@"swf"];
}

static NSString *MimeForFilename(NSString *name) {
    NSString *ext = [[name pathExtension] lowercaseString];
    if ([ext isEqualToString:@"jpg"] || [ext isEqualToString:@"jpeg"]) return @"image/jpeg";
    if ([ext isEqualToString:@"png"]) return @"image/png";
    if ([ext isEqualToString:@"gif"]) return @"image/gif";
    if ([ext isEqualToString:@"webp"]) return @"image/webp";
    if ([ext isEqualToString:@"bmp"]) return @"image/bmp";
    if ([ext isEqualToString:@"heic"]) return @"image/heic";
    if ([ext isEqualToString:@"mp4"] || [ext isEqualToString:@"m4v"]) return @"video/mp4";
    if ([ext isEqualToString:@"mov"]) return @"video/quicktime";
    if ([ext isEqualToString:@"pdf"]) return @"application/pdf";
    if ([ext isEqualToString:@"txt"]) return @"text/plain; charset=utf-8";
    if ([ext isEqualToString:@"json"]) return @"application/json; charset=utf-8";
    return @"application/octet-stream";
}

static BOOL IsVideoFilename(NSString *name) {
    NSString *ext = [[name pathExtension] lowercaseString];
    return [ext isEqualToString:@"mp4"] || [ext isEqualToString:@"mov"] ||
           [ext isEqualToString:@"m4v"] || [ext isEqualToString:@"3gp"];
}

static NSString *ISOStringFromDate(NSDate *date) {
    if (!date) return @"";
    static NSDateFormatter *fmt = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        fmt = [[NSDateFormatter alloc] init];
        fmt.locale = [NSLocale localeWithLocaleIdentifier:@"en_US_POSIX"];
        fmt.dateFormat = @"yyyy-MM-dd'T'HH:mm:ss";
    });
    @synchronized (fmt) {
        return [fmt stringFromDate:date] ?: @"";
    }
}

static BOOL ParseStrictUInt64(NSString *str, uint64_t *outVal) {
    if (!str) {
        if (outVal) *outVal = 0;
        return YES;
    }
    NSString *trimmed = [str stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (trimmed.length == 0 || trimmed.length > 20) return NO;
    const char *cstr = [trimmed UTF8String];
    if (!cstr || cstr[0] == '\0') return NO;
    for (const char *p = cstr; *p; p++) {
        if (*p < '0' || *p > '9') return NO;
    }
    errno = 0;
    char *end = NULL;
    unsigned long long val = strtoull(cstr, &end, 10);
    if (errno == ERANGE || !end || *end != '\0') return NO;
    if (outVal) *outVal = (uint64_t)val;
    return YES;
}

static ssize_t RecvRetryFD(int fd, void *buf, size_t len) {
    while (YES) {
        ssize_t n = recv(fd, buf, len, 0);
        if (n < 0 && errno == EINTR) continue;
        return n;
    }
}

static BOOL WriteAllFD(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, p + sent, len - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return NO;
        }
        sent += (size_t)n;
    }
    return YES;
}

static BOOL WriteAllFileFD(int fileFD, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fileFD, p + written, len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            return NO;
        }
        written += (size_t)n;
    }
    return YES;
}

static NSString *FormDecode(NSString *str) {
    NSString *plus = [str stringByReplacingOccurrencesOfString:@"+" withString:@" "];
    return [plus stringByRemovingPercentEncoding] ?: plus;
}

static NSString *ExtractSessionCookie(NSDictionary<NSString *, NSString *> *headers) {
    NSString *cookie = headers[@"cookie"];
    if (cookie.length == 0) return nil;
    NSArray<NSString *> *parts = [cookie componentsSeparatedByString:@";"];
    for (NSString *part in parts) {
        NSString *trimmed = [part stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        if ([trimmed hasPrefix:@"ipad_fotos_sid="]) {
            NSString *tok = [trimmed substringFromIndex:@"ipad_fotos_sid=".length];
            if (tok.length > 0) return tok;
        }
    }
    return nil;
}

static NSString *HTTPStatusText(int status) {
    switch (status) {
        case 200: return @"OK";
        case 206: return @"Partial Content";
        case 302: return @"Found";
        case 400: return @"Bad Request";
        case 401: return @"Unauthorized";
        case 403: return @"Forbidden";
        case 404: return @"Not Found";
        case 405: return @"Method Not Allowed";
        case 408: return @"Request Timeout";
        case 411: return @"Length Required";
        case 413: return @"Payload Too Large";
        case 416: return @"Range Not Satisfiable";
        case 429: return @"Too Many Requests";
        case 500: return @"Internal Server Error";
        case 503: return @"Service Unavailable";
        case 507: return @"Insufficient Storage";
        default:  return @"Error";
    }
}

typedef NS_ENUM(NSInteger, ByteRangeParseResult) {
    ByteRangeNone = 0,
    ByteRangeValid = 1,
    ByteRangeUnsatisfiable = 2
};

static ByteRangeParseResult ParseByteRangeHeader(NSString *rangeHdr,
                                                 uint64_t fileSize,
                                                 uint64_t *outStart,
                                                 uint64_t *outEnd) {
    if (rangeHdr.length == 0) return ByteRangeNone;
    NSString *trimmed = [rangeHdr stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    if (![[trimmed lowercaseString] hasPrefix:@"bytes="]) return ByteRangeNone;
    NSString *spec = [[trimmed substringFromIndex:6] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
    // Multi-range requests: fall back to full 200 response per RFC 7233.
    if ([spec containsString:@","]) return ByteRangeNone;

    NSRange dash = [spec rangeOfString:@"-"];
    if (dash.location == NSNotFound) return ByteRangeNone;
    if (fileSize == 0) return ByteRangeUnsatisfiable;

    NSString *startStr = [spec substringToIndex:dash.location];
    NSString *endStr = [spec substringFromIndex:dash.location + 1];

    uint64_t start = 0;
    uint64_t end = fileSize - 1;

    if (startStr.length == 0) {
        // Suffix range: bytes=-N
        uint64_t suffix = 0;
        if (endStr.length == 0 || !ParseStrictUInt64(endStr, &suffix) || suffix == 0) {
            return ByteRangeUnsatisfiable;
        }
        start = (suffix >= fileSize) ? 0 : (fileSize - suffix);
        end = fileSize - 1;
    } else {
        if (!ParseStrictUInt64(startStr, &start) || start >= fileSize) {
            return ByteRangeUnsatisfiable;
        }
        if (endStr.length > 0) {
            if (!ParseStrictUInt64(endStr, &end)) return ByteRangeUnsatisfiable;
            if (end < start) return ByteRangeUnsatisfiable;
            if (end >= fileSize) end = fileSize - 1;
        } else {
            end = fileSize - 1;
        }
    }

    if (outStart) *outStart = start;
    if (outEnd) *outEnd = end;
    return ByteRangeValid;
}

#pragma mark - PhotoHTTPServer

@implementation PhotoHTTPServer

+ (NSString *)wifiIPAddress {
    NSString *bestEn0 = nil;
    NSString *fallback = nil;
    struct ifaddrs *interfaces = NULL;
    if (getifaddrs(&interfaces) == 0) {
        struct ifaddrs *temp = interfaces;
        while (temp != NULL) {
            if (temp->ifa_addr &&
                temp->ifa_addr->sa_family == AF_INET &&
                (temp->ifa_flags & IFF_UP) &&
                !(temp->ifa_flags & IFF_LOOPBACK)) {
                NSString *ifName = [NSString stringWithUTF8String:temp->ifa_name];
                if ([ifName isEqualToString:@"en0"] || [ifName isEqualToString:@"en1"]) {
                    char buf[INET_ADDRSTRLEN];
                    struct sockaddr_in *sin = (struct sockaddr_in *)temp->ifa_addr;
                    if (inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf))) {
                        NSString *ip = [NSString stringWithUTF8String:buf];
                        if (ip.length > 0 && ![ip isEqualToString:@"0.0.0.0"]) {
                            BOOL isLinkLocal = [ip hasPrefix:@"169.254."];
                            if ([ifName isEqualToString:@"en0"] && !isLinkLocal) {
                                bestEn0 = ip;
                                break;
                            }
                            if (!fallback || (!isLinkLocal && [fallback hasPrefix:@"169.254."])) {
                                fallback = ip;
                            }
                        }
                    }
                }
            }
            temp = temp->ifa_next;
        }
        freeifaddrs(interfaces);
    }
    return bestEn0 ?: fallback;
}

+ (NSString *)documentsDirectory {
    NSString *docs = NSSearchPathForDirectoriesInDomains(NSDocumentDirectory, NSUserDomainMask, YES).firstObject;
    return docs ?: NSTemporaryDirectory();
}

+ (NSDictionary<NSString *, NSNumber *> *)storageInfo {
    NSError *err = nil;
    NSDictionary *attrs = [[NSFileManager defaultManager] attributesOfFileSystemForPath:NSHomeDirectory() error:&err];
    unsigned long long freeB = [attrs[NSFileSystemFreeSize] unsignedLongLongValue];
    unsigned long long totalB = [attrs[NSFileSystemSize] unsignedLongLongValue];
    return @{@"freeBytes": @(freeB), @"totalBytes": @(totalB)};
}

- (instancetype)init {
    self = [super init];
    if (self) {
        signal(SIGPIPE, SIG_IGN);
        _listenFD = -1;
        _port = 8080;
        _username = @"matias";
        _password = @"ipad2026";
        _serverQueue = dispatch_queue_create("com.matiasvaldivia.ipadfotos.server", DISPATCH_QUEUE_SERIAL);
        dispatch_queue_set_specific(_serverQueue, kServerQueueSpecificKey, (void *)kServerQueueSpecificKey, NULL);
        _workerQueue = [[NSOperationQueue alloc] init];
        _workerQueue.name = @"com.matiasvaldivia.ipadfotos.workers";
        _workerQueue.maxConcurrentOperationCount = 4;
        _sessions = [NSMutableDictionary dictionary];
        _authFailures = [NSMutableDictionary dictionary];
    }
    return self;
}

- (void)dealloc {
    [self stop];
}

- (void)cleanupStaleTempUploads {
    NSString *tmpDir = NSTemporaryDirectory();
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *entries = [fm contentsOfDirectoryAtPath:tmpDir error:nil] ?: @[];
    for (NSString *name in entries) {
        if ([name hasPrefix:@"upload_"] || [name hasPrefix:@"videoexp_"]) {
            [fm removeItemAtPath:[tmpDir stringByAppendingPathComponent:name] error:nil];
        }
    }
}

- (void)emitLog:(NSString *)msg {
    void (^cb)(NSString *) = self.onLog;
    if (!cb) return;
    NSString *copyMsg = [msg copy];
    dispatch_async(dispatch_get_main_queue(), ^{
        cb(copyMsg);
    });
}

- (void)emitStatsChanged {
    void (^cb)(void) = self.onStatsChanged;
    if (!cb) return;
    dispatch_async(dispatch_get_main_queue(), ^{
        cb();
    });
}

- (void)invalidateAllSessions {
    @synchronized (self.sessions) {
        [self.sessions removeAllObjects];
    }
}

- (BOOL)startWithError:(NSError **)error {
    [self stop];
    [self cleanupStaleTempUploads];

    NSUInteger listenPort = self.port;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) {
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:errno userInfo:@{NSLocalizedDescriptionKey: @"No se pudo crear socket"}];
        return NO;
    }

    int yes = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &yes, sizeof(yes));

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_len = sizeof(addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)listenPort);
    addr.sin_addr.s_addr = INADDR_ANY;

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        int e = errno;
        close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:@{NSLocalizedDescriptionKey: [NSString stringWithFormat:@"Puerto %lu ocupado (errno %d)", (unsigned long)listenPort, e]}];
        return NO;
    }

    if (listen(fd, 32) < 0) {
        int e = errno;
        close(fd);
        if (error) *error = [NSError errorWithDomain:NSPOSIXErrorDomain code:e userInfo:@{NSLocalizedDescriptionKey: @"Error al escuchar puerto"}];
        return NO;
    }

    self.listenFD = fd;
    self.isRunning = YES;

    dispatch_semaphore_t closeSem = dispatch_semaphore_create(0);
    self.acceptCloseSem = closeSem;

    dispatch_source_t src = dispatch_source_create(DISPATCH_SOURCE_TYPE_READ, (uintptr_t)fd, 0, self.serverQueue);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(src, ^{
        __strong typeof(weakSelf) strongSelf = weakSelf;
        if (!strongSelf || !strongSelf.isRunning) return;
        struct sockaddr_in clientAddr;
        socklen_t clientLen = sizeof(clientAddr);
        int cfd = accept(strongSelf.listenFD, (struct sockaddr *)&clientAddr, &clientLen);
        if (cfd < 0) return;

        int one = 1;
        setsockopt(cfd, SOL_SOCKET, SO_NOSIGPIPE, &one, sizeof(one));
        struct timeval tv;
        tv.tv_sec = 60;
        tv.tv_usec = 0;
        setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

        if (strongSelf.workerQueue.operationCount >= kMaxQueuedConnections) {
            const char *busy = "HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nContent-Length: 0\r\n\r\n";
            WriteAllFD(cfd, busy, strlen(busy));
            close(cfd);
            return;
        }

        char ipBuf[INET_ADDRSTRLEN] = {0};
        inet_ntop(AF_INET, &clientAddr.sin_addr, ipBuf, sizeof(ipBuf));
        NSString *clientIP = [NSString stringWithUTF8String:ipBuf] ?: @"0.0.0.0";

        [strongSelf.workerQueue addOperationWithBlock:^{
            @autoreleasepool {
                [strongSelf handleClientFD:cfd clientIP:clientIP];
            }
            close(cfd);
        }];
    });

    dispatch_source_set_cancel_handler(src, ^{
        if (fd >= 0) close(fd);
        dispatch_semaphore_signal(closeSem);
    });

    self.acceptSource = src;
    dispatch_resume(src);

    [self emitLog:[NSString stringWithFormat:@"Servidor HTTP activo en puerto %lu", (unsigned long)listenPort]];
    return YES;
}

- (void)stop {
    self.isRunning = NO;
    dispatch_source_t src = self.acceptSource;
    dispatch_semaphore_t closeSem = self.acceptCloseSem;
    self.acceptSource = nil;
    self.acceptCloseSem = nil;
    self.listenFD = -1;

    if (src) {
        dispatch_source_cancel(src);
        if (closeSem && dispatch_get_specific(kServerQueueSpecificKey) != kServerQueueSpecificKey) {
            dispatch_semaphore_wait(closeSem, dispatch_time(DISPATCH_TIME_NOW, 2LL * (int64_t)NSEC_PER_SEC));
        }
    }
}

#pragma mark - Rate Limiting & Sessions

- (BOOL)isRateLimitedIP:(NSString *)ip retryAfter:(NSInteger *)retryAfterOut {
    if (ip.length == 0) return NO;
    NSTimeInterval now = [[NSDate date] timeIntervalSinceReferenceDate];
    @synchronized (self.authFailures) {
        NSMutableDictionary *entry = self.authFailures[ip];
        if (!entry) return NO;
        NSTimeInterval lockUntil = [entry[@"lockUntil"] doubleValue];
        if (lockUntil > now) {
            if (retryAfterOut) *retryAfterOut = (NSInteger)ceil(lockUntil - now);
            return YES;
        }
        return NO;
    }
}

- (void)recordAuthFailureForIP:(NSString *)ip {
    if (ip.length == 0) return;
    NSTimeInterval now = [[NSDate date] timeIntervalSinceReferenceDate];
    @synchronized (self.authFailures) {
        if (self.authFailures.count >= kAuthMaxTrackedIPs && !self.authFailures[ip]) {
            // Evict expired entries to keep memory bounded
            NSMutableArray<NSString *> *stale = [NSMutableArray array];
            for (NSString *k in self.authFailures) {
                NSDictionary *e = self.authFailures[k];
                NSTimeInterval ws = [e[@"windowStart"] doubleValue];
                NSTimeInterval lu = [e[@"lockUntil"] doubleValue];
                if (now - ws > kAuthWindowSeconds && lu <= now) {
                    [stale addObject:k];
                }
            }
            [self.authFailures removeObjectsForKeys:stale];
            if (self.authFailures.count >= kAuthMaxTrackedIPs) {
                [self.authFailures removeAllObjects];
            }
        }

        NSMutableDictionary *entry = self.authFailures[ip];
        if (!entry) {
            entry = [NSMutableDictionary dictionaryWithObjectsAndKeys:
                     @1, @"count",
                     @(now), @"windowStart",
                     @0.0, @"lockUntil",
                     nil];
            self.authFailures[ip] = entry;
            return;
        }

        NSTimeInterval ws = [entry[@"windowStart"] doubleValue];
        if (now - ws > kAuthWindowSeconds) {
            entry[@"count"] = @1;
            entry[@"windowStart"] = @(now);
            entry[@"lockUntil"] = @0.0;
        } else {
            NSUInteger count = [entry[@"count"] unsignedIntegerValue] + 1;
            entry[@"count"] = @(count);
            if (count >= kAuthMaxFailures) {
                entry[@"lockUntil"] = @(now + kAuthLockoutSeconds);
                [self emitLog:[NSString stringWithFormat:@"IP bloqueada 60s por intentos fallidos: %@", ip]];
            }
        }
    }
}

- (void)clearAuthFailuresForIP:(NSString *)ip {
    if (ip.length == 0) return;
    @synchronized (self.authFailures) {
        [self.authFailures removeObjectForKey:ip];
    }
}

- (NSString *)createSessionToken {
    NSString *tok = GenerateSessionToken();
    NSDate *now = [NSDate date];
    NSDate *expiry = [now dateByAddingTimeInterval:kSessionTTLSeconds];
    @synchronized (self.sessions) {
        // Prune expired sessions
        NSMutableArray<NSString *> *expired = [NSMutableArray array];
        for (NSString *k in self.sessions) {
            if ([self.sessions[k] compare:now] != NSOrderedDescending) {
                [expired addObject:k];
            }
        }
        [self.sessions removeObjectsForKeys:expired];

        // Cap total sessions
        while (self.sessions.count >= kMaxActiveSessions) {
            NSString *oldestKey = nil;
            NSDate *oldestDate = nil;
            for (NSString *k in self.sessions) {
                NSDate *d = self.sessions[k];
                if (!oldestDate || [d compare:oldestDate] == NSOrderedAscending) {
                    oldestDate = d;
                    oldestKey = k;
                }
            }
            if (oldestKey) [self.sessions removeObjectForKey:oldestKey];
            else break;
        }
        self.sessions[tok] = expiry;
    }
    return tok;
}

- (BOOL)isAuthorizedHeaders:(NSDictionary<NSString *, NSString *> *)headers
                   clientIP:(NSString *)clientIP
                rateLimited:(BOOL *)rateLimitedOut
                 retryAfter:(NSInteger *)retryAfterOut {
    if (rateLimitedOut) *rateLimitedOut = NO;
    if (retryAfterOut) *retryAfterOut = 0;

    NSString *tok = ExtractSessionCookie(headers);
    if (tok.length > 0) {
        NSDate *now = [NSDate date];
        @synchronized (self.sessions) {
            NSDate *exp = self.sessions[tok];
            if (exp) {
                if ([exp compare:now] == NSOrderedDescending) {
                    return YES;
                }
                [self.sessions removeObjectForKey:tok];
            }
        }
    }

    NSString *auth = headers[@"authorization"];
    if (auth.length > 6 && [[[auth substringToIndex:6] lowercaseString] isEqualToString:@"basic "]) {
        NSInteger retry = 0;
        if ([self isRateLimitedIP:clientIP retryAfter:&retry]) {
            if (rateLimitedOut) *rateLimitedOut = YES;
            if (retryAfterOut) *retryAfterOut = retry;
            return NO;
        }

        NSString *b64 = [[auth substringFromIndex:6] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
        NSData *dec = [[NSData alloc] initWithBase64EncodedString:b64 options:0];
        if (dec) {
            NSString *pair = [[NSString alloc] initWithData:dec encoding:NSUTF8StringEncoding];
            NSRange colon = [pair rangeOfString:@":"];
            if (colon.location != NSNotFound) {
                NSString *u = [pair substringToIndex:colon.location];
                NSString *p = [pair substringFromIndex:colon.location + 1];
                NSString *expectedUser = self.username ?: @"";
                NSString *expectedPass = self.password ?: @"";
                BOOL userOK = ConstantTimeEqualStrings(u, expectedUser);
                BOOL passOK = ConstantTimeEqualStrings(p, expectedPass);
                if (userOK && passOK) {
                    [self clearAuthFailuresForIP:clientIP];
                    return YES;
                }
            }
        }
        [self recordAuthFailureForIP:clientIP];
    }
    return NO;
}

#pragma mark - HTTP Responses

- (void)sendResponseFD:(int)fd
                status:(int)status
            statusText:(NSString *)statusText
           contentType:(NSString *)contentType
          extraHeaders:(NSDictionary<NSString *, NSString *> *)extraHeaders
                  body:(NSData *)body
              headOnly:(BOOL)headOnly {
    NSMutableString *hdr = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n", status, SanitizeHeaderValue(statusText ?: HTTPStatusText(status))];
    [hdr appendFormat:@"Content-Type: %@\r\n", SanitizeHeaderValue(contentType ?: @"text/plain; charset=utf-8")];
    [hdr appendFormat:@"Content-Length: %llu\r\n", (unsigned long long)body.length];
    [hdr appendString:@"X-Content-Type-Options: nosniff\r\n"];
    [hdr appendString:@"Connection: close\r\n"];
    for (NSString *k in extraHeaders) {
        NSString *sk = SanitizeHeaderValue(k);
        NSString *sv = SanitizeHeaderValue(extraHeaders[k]);
        if (sk.length > 0) {
            [hdr appendFormat:@"%@: %@\r\n", sk, sv];
        }
    }
    [hdr appendString:@"\r\n"];
    NSData *hdrData = [hdr dataUsingEncoding:NSUTF8StringEncoding];
    if (!WriteAllFD(fd, hdrData.bytes, hdrData.length)) return;
    if (!headOnly && body.length > 0) {
        WriteAllFD(fd, body.bytes, body.length);
    }
}

- (void)sendResponseFD:(int)fd
                status:(int)status
            statusText:(NSString *)statusText
           contentType:(NSString *)contentType
          extraHeaders:(NSDictionary<NSString *, NSString *> *)extraHeaders
                  body:(NSData *)body {
    [self sendResponseFD:fd status:status statusText:statusText contentType:contentType extraHeaders:extraHeaders body:body headOnly:NO];
}

- (void)sendJSONFD:(int)fd status:(int)status object:(id)obj extraHeaders:(NSDictionary<NSString *, NSString *> *)extra {
    NSError *err = nil;
    NSData *data = [NSJSONSerialization dataWithJSONObject:obj options:0 error:&err];
    if (!data) data = [@"{}" dataUsingEncoding:NSUTF8StringEncoding];
    NSMutableDictionary *hdrs = [NSMutableDictionary dictionaryWithDictionary:extra ?: @{}];
    hdrs[@"Cache-Control"] = @"no-store";
    [self sendResponseFD:fd
                  status:status
              statusText:HTTPStatusText(status)
             contentType:@"application/json; charset=utf-8"
            extraHeaders:hdrs
                    body:data];
}

- (void)sendJSONFD:(int)fd status:(int)status object:(id)obj {
    [self sendJSONFD:fd status:status object:obj extraHeaders:nil];
}

- (void)sendRedirectFD:(int)fd location:(NSString *)loc extraHeaders:(NSDictionary<NSString *, NSString *> *)extra {
    NSMutableDictionary *h = [NSMutableDictionary dictionaryWithDictionary:extra ?: @{}];
    h[@"Location"] = loc;
    [self sendResponseFD:fd status:302 statusText:@"Found" contentType:@"text/plain" extraHeaders:h body:[NSData data]];
}

- (void)streamFileFD:(int)fd
            filePath:(NSString *)filePath
         contentType:(NSString *)contentType
         rangeHeader:(NSString *)rangeHeader
        extraHeaders:(NSDictionary<NSString *, NSString *> *)extraHeaders
            headOnly:(BOOL)headOnly {
    int fileFD = open([filePath fileSystemRepresentation], O_RDONLY);
    if (fileFD < 0) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Archivo no encontrado"}];
        return;
    }

    struct stat st;
    if (fstat(fileFD, &st) != 0 || !S_ISREG(st.st_mode)) {
        close(fileFD);
        [self sendJSONFD:fd status:404 object:@{@"error": @"Archivo no encontrado"}];
        return;
    }

    uint64_t fileSize = (uint64_t)st.st_size;
    uint64_t rangeStart = 0;
    uint64_t rangeEnd = (fileSize > 0) ? (fileSize - 1) : 0;
    int status = 200;

    ByteRangeParseResult rangeRes = ParseByteRangeHeader(rangeHeader, fileSize, &rangeStart, &rangeEnd);
    if (rangeRes == ByteRangeUnsatisfiable) {
        close(fileFD);
        [self sendResponseFD:fd
                      status:416
                  statusText:@"Range Not Satisfiable"
                 contentType:@"text/plain; charset=utf-8"
                extraHeaders:@{
                    @"Accept-Ranges": @"bytes",
                    @"Content-Range": [NSString stringWithFormat:@"bytes */%llu", (unsigned long long)fileSize]
                }
                        body:[NSData data]
                    headOnly:headOnly];
        return;
    }

    uint64_t bytesToSend = fileSize;
    if (rangeRes == ByteRangeValid) {
        status = 206;
        bytesToSend = (rangeEnd - rangeStart) + 1;
        if (lseek(fileFD, (off_t)rangeStart, SEEK_SET) < 0) {
            close(fileFD);
            [self sendJSONFD:fd status:500 object:@{@"error": @"Error posicionando archivo"}];
            return;
        }
    }

    NSMutableString *hdr = [NSMutableString stringWithFormat:@"HTTP/1.1 %d %@\r\n", status, HTTPStatusText(status)];
    [hdr appendFormat:@"Content-Type: %@\r\n", SanitizeHeaderValue(contentType ?: @"application/octet-stream")];
    [hdr appendFormat:@"Content-Length: %llu\r\n", (unsigned long long)bytesToSend];
    [hdr appendString:@"Accept-Ranges: bytes\r\n"];
    [hdr appendString:@"X-Content-Type-Options: nosniff\r\n"];
    if (status == 206) {
        [hdr appendFormat:@"Content-Range: bytes %llu-%llu/%llu\r\n",
         (unsigned long long)rangeStart,
         (unsigned long long)rangeEnd,
         (unsigned long long)fileSize];
    }
    [hdr appendString:@"Connection: close\r\n"];
    for (NSString *k in extraHeaders) {
        NSString *sk = SanitizeHeaderValue(k);
        NSString *sv = SanitizeHeaderValue(extraHeaders[k]);
        if (sk.length > 0) {
            [hdr appendFormat:@"%@: %@\r\n", sk, sv];
        }
    }
    [hdr appendString:@"\r\n"];

    NSData *hdrData = [hdr dataUsingEncoding:NSUTF8StringEncoding];
    if (!WriteAllFD(fd, hdrData.bytes, hdrData.length)) {
        close(fileFD);
        return;
    }

    if (!headOnly && bytesToSend > 0) {
        uint8_t buf[65536];
        uint64_t remaining = bytesToSend;
        while (remaining > 0) {
            size_t want = (size_t)MIN((uint64_t)sizeof(buf), remaining);
            ssize_t n = read(fileFD, buf, want);
            if (n < 0) {
                if (errno == EINTR) continue;
                break;
            }
            if (n == 0) break;
            if (!WriteAllFD(fd, buf, (size_t)n)) break;
            remaining -= (uint64_t)n;
        }
    }
    close(fileFD);
}

#pragma mark - Client Request Handler

- (void)handleClientFD:(int)fd clientIP:(NSString *)clientIP {
    NSMutableData *headerBuf = [NSMutableData dataWithCapacity:4096];
    NSData *sep = [@"\r\n\r\n" dataUsingEncoding:NSASCIIStringEncoding];
    NSRange sepRange = NSMakeRange(NSNotFound, 0);
    uint8_t tmp[4096];

    while (sepRange.location == NSNotFound && headerBuf.length < 65536) {
        ssize_t n = RecvRetryFD(fd, tmp, sizeof(tmp));
        if (n <= 0) return;
        [headerBuf appendBytes:tmp length:(NSUInteger)n];
        sepRange = [headerBuf rangeOfData:sep options:0 range:NSMakeRange(0, headerBuf.length)];
    }
    if (sepRange.location == NSNotFound) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Cabecera HTTP demasiado grande o incompleta"}];
        return;
    }

    NSData *rawHeaderData = [headerBuf subdataWithRange:NSMakeRange(0, sepRange.location)];
    NSUInteger bodyOffset = NSMaxRange(sepRange);
    NSData *initialBody = [headerBuf subdataWithRange:NSMakeRange(bodyOffset, headerBuf.length - bodyOffset)];

    NSString *headerStr = [[NSString alloc] initWithData:rawHeaderData encoding:NSUTF8StringEncoding];
    if (!headerStr) headerStr = [[NSString alloc] initWithData:rawHeaderData encoding:NSISOLatin1StringEncoding];
    if (!headerStr) return;

    NSArray<NSString *> *lines = [headerStr componentsSeparatedByString:@"\r\n"];
    if (lines.count == 0) return;
    NSArray<NSString *> *reqParts = [lines[0] componentsSeparatedByString:@" "];
    if (reqParts.count < 2) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Solicitud HTTP inválida"}];
        return;
    }

    NSString *method = [reqParts[0] uppercaseString];
    NSString *rawTarget = reqParts[1];
    if (![rawTarget hasPrefix:@"/"]) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Ruta HTTP inválida"}];
        return;
    }

    NSMutableDictionary<NSString *, NSString *> *headers = [NSMutableDictionary dictionary];
    for (NSUInteger i = 1; i < lines.count; i++) {
        NSRange colon = [lines[i] rangeOfString:@":"];
        if (colon.location != NSNotFound) {
            NSString *k = [[[lines[i] substringToIndex:colon.location] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]] lowercaseString];
            NSString *v = [[lines[i] substringFromIndex:colon.location + 1] stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceCharacterSet]];
            if (k.length > 0) headers[k] = v;
        }
    }

    NSURLComponents *comps = [NSURLComponents componentsWithString:[@"http://localhost" stringByAppendingString:rawTarget]];
    if (!comps || comps.path.length == 0) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"URL malformada"}];
        return;
    }
    NSString *path = comps.path;
    NSMutableDictionary<NSString *, NSString *> *query = [NSMutableDictionary dictionary];
    for (NSURLQueryItem *qi in comps.queryItems) {
        if (qi.name && qi.value) query[qi.name] = qi.value;
    }

    uint64_t contentLength = 0;
    if (headers[@"content-length"] != nil) {
        if (!ParseStrictUInt64(headers[@"content-length"], &contentLength)) {
            [self sendJSONFD:fd status:400 object:@{@"error": @"Content-Length inválido"}];
            return;
        }
    }

    // Streamed upload endpoints (write directly to disk via POSIX I/O to stay well under 512 MB RAM)
    BOOL isStreamUpload = ([method isEqualToString:@"POST"] &&
                           ([path isEqualToString:@"/api/photos/upload"] || [path isEqualToString:@"/api/docs/upload"]));

    NSData *bodyData = nil;
    NSString *tempUploadPath = nil;

    if (isStreamUpload) {
        BOOL rateLimited = NO;
        NSInteger retryAfter = 0;
        if (![self isAuthorizedHeaders:headers clientIP:clientIP rateLimited:&rateLimited retryAfter:&retryAfter]) {
            if (rateLimited) {
                [self sendJSONFD:fd status:429 object:@{@"error": @"Demasiados intentos fallidos. Esperá un minuto."} extraHeaders:@{@"Retry-After": [NSString stringWithFormat:@"%ld", (long)retryAfter]}];
            } else {
                [self sendJSONFD:fd status:401 object:@{@"error": @"No autorizado"}];
            }
            return;
        }
        if (headers[@"content-length"] == nil) {
            [self sendJSONFD:fd status:411 object:@{@"error": @"Content-Length requerido para subir archivos"}];
            return;
        }
        if (contentLength == 0) {
            [self sendJSONFD:fd status:400 object:@{@"error": @"Archivo vacío"}];
            return;
        }

        // Verify disk space before accepting upload
        NSDictionary *stor = [PhotoHTTPServer storageInfo];
        uint64_t freeBytes = [stor[@"freeBytes"] unsignedLongLongValue];
        if (freeBytes <= kUploadMinFreeHeadroomBytes || contentLength > (freeBytes - kUploadMinFreeHeadroomBytes)) {
            [self sendJSONFD:fd status:507 object:@{@"error": @"Espacio insuficiente en el iPad"}];
            return;
        }

        // Expect: 100-continue support AFTER auth & space checks
        if ([[headers[@"expect"] lowercaseString] containsString:@"100-continue"]) {
            const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
            if (!WriteAllFD(fd, cont, strlen(cont))) return;
        }

        NSString *name = SanitizeFilename(query[@"name"] ?: @"upload.jpg");
        NSString *ext = [name pathExtension];
        NSString *tempName = [NSString stringWithFormat:@"upload_%@%@",
                              [[NSUUID UUID] UUIDString],
                              (ext.length ? [@"." stringByAppendingString:ext] : @"")];
        tempUploadPath = [NSTemporaryDirectory() stringByAppendingPathComponent:tempName];

        int outFD = open([tempUploadPath fileSystemRepresentation], O_WRONLY | O_CREAT | O_TRUNC, 0600);
        if (outFD < 0) {
            [self sendJSONFD:fd status:500 object:@{@"error": @"No se pudo crear archivo temporal"}];
            return;
        }

        uint64_t remaining = contentLength;
        BOOL writeOK = YES;
        if (initialBody.length > 0 && remaining > 0) {
            size_t toWrite = (size_t)MIN((uint64_t)initialBody.length, remaining);
            writeOK = WriteAllFileFD(outFD, initialBody.bytes, toWrite);
            remaining -= (uint64_t)toWrite;
        }
        uint8_t buf[65536];
        while (writeOK && remaining > 0) {
            size_t want = (size_t)MIN((uint64_t)sizeof(buf), remaining);
            ssize_t n = RecvRetryFD(fd, buf, want);
            if (n <= 0) {
                close(outFD);
                [[NSFileManager defaultManager] removeItemAtPath:tempUploadPath error:nil];
                return;
            }
            if (!WriteAllFileFD(outFD, buf, (size_t)n)) {
                writeOK = NO;
                break;
            }
            remaining -= (uint64_t)n;
        }
        close(outFD);

        if (!writeOK) {
            [[NSFileManager defaultManager] removeItemAtPath:tempUploadPath error:nil];
            [self sendJSONFD:fd status:507 object:@{@"error": @"Error escribiendo en el almacenamiento del iPad"}];
            return;
        }
    } else {
        if ([[headers[@"expect"] lowercaseString] containsString:@"100-continue"]) {
            const char *cont = "HTTP/1.1 100 Continue\r\n\r\n";
            if (!WriteAllFD(fd, cont, strlen(cont))) return;
        }
        if (contentLength > kMaxInMemoryBodyBytes) {
            [self sendJSONFD:fd status:413 object:@{@"error": @"Cuerpo de solicitud demasiado grande"}];
            return;
        }
        if (contentLength > 0) {
            NSMutableData *mb = [NSMutableData dataWithCapacity:(NSUInteger)contentLength];
            if (initialBody.length > 0) {
                NSUInteger take = (NSUInteger)MIN((uint64_t)initialBody.length, contentLength);
                [mb appendBytes:initialBody.bytes length:take];
            }
            uint8_t buf[16384];
            while ((uint64_t)mb.length < contentLength) {
                size_t want = (size_t)MIN((uint64_t)sizeof(buf), contentLength - (uint64_t)mb.length);
                ssize_t n = RecvRetryFD(fd, buf, want);
                if (n <= 0) return;
                [mb appendBytes:buf length:(NSUInteger)n];
            }
            bodyData = mb;
        }
    }

    BOOL isHead = [method isEqualToString:@"HEAD"];
    BOOL isGetOrHead = ([method isEqualToString:@"GET"] || isHead);

    // Public routes
    if ([path isEqualToString:@"/login"]) {
        if ([method isEqualToString:@"POST"]) {
            NSInteger retryAfter = 0;
            if ([self isRateLimitedIP:clientIP retryAfter:&retryAfter]) {
                NSString *msg = [NSString stringWithFormat:@"Demasiados intentos fallidos. Esperá %ld segundos e intentá de nuevo.", (long)retryAfter];
                [self sendLoginHTMLFD:fd status:429 errorMessage:msg extraHeaders:@{@"Retry-After": [NSString stringWithFormat:@"%ld", (long)retryAfter]}];
                return;
            }
            NSString *form = [[NSString alloc] initWithData:bodyData ?: [NSData data] encoding:NSUTF8StringEncoding] ?: @"";
            NSString *u = @"", *p = @"";
            for (NSString *kv in [form componentsSeparatedByString:@"&"]) {
                NSRange eq = [kv rangeOfString:@"="];
                if (eq.location != NSNotFound) {
                    NSString *k = FormDecode([kv substringToIndex:eq.location]);
                    NSString *v = FormDecode([kv substringFromIndex:eq.location + 1]);
                    if ([k isEqualToString:@"user"]) u = v;
                    if ([k isEqualToString:@"pass"]) p = v;
                }
            }
            BOOL userOK = ConstantTimeEqualStrings(u, self.username ?: @"");
            BOOL passOK = ConstantTimeEqualStrings(p, self.password ?: @"");
            if (userOK && passOK) {
                [self clearAuthFailuresForIP:clientIP];
                NSString *tok = [self createSessionToken];
                [self emitLog:[NSString stringWithFormat:@"Login OK desde %@", clientIP]];
                NSString *cookieHdr = [NSString stringWithFormat:@"ipad_fotos_sid=%@; Path=/; HttpOnly; SameSite=Lax", tok];
                [self sendRedirectFD:fd location:@"/" extraHeaders:@{@"Set-Cookie": cookieHdr}];
            } else {
                [self recordAuthFailureForIP:clientIP];
                [self emitLog:[NSString stringWithFormat:@"Login fallido desde %@", clientIP]];
                [self sendLoginHTMLFD:fd status:401 errorMessage:@"Usuario o contraseña incorrectos." extraHeaders:nil];
            }
            return;
        }
        [self sendLoginHTMLFD:fd status:200 errorMessage:nil extraHeaders:nil];
        return;
    }

    if ([path isEqualToString:@"/logout"]) {
        NSString *tok = ExtractSessionCookie(headers);
        if (tok.length > 0) {
            @synchronized (self.sessions) {
                [self.sessions removeObjectForKey:tok];
            }
            [self emitLog:[NSString stringWithFormat:@"Sesión cerrada desde %@", clientIP]];
        }
        [self sendRedirectFD:fd location:@"/login" extraHeaders:@{@"Set-Cookie": @"ipad_fotos_sid=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax"}];
        return;
    }

    // Auth guard for everything else
    BOOL rateLimited = NO;
    NSInteger retryAfter = 0;
    if (![self isAuthorizedHeaders:headers clientIP:clientIP rateLimited:&rateLimited retryAfter:&retryAfter]) {
        if (rateLimited) {
            NSDictionary *extra = @{@"Retry-After": [NSString stringWithFormat:@"%ld", (long)retryAfter]};
            if ([path hasPrefix:@"/api/"]) {
                [self sendJSONFD:fd status:429 object:@{@"error": @"Demasiados intentos fallidos. Esperá un minuto."} extraHeaders:extra];
            } else {
                NSString *msg = [NSString stringWithFormat:@"Demasiados intentos fallidos. Esperá %ld segundos e intentá de nuevo.", (long)retryAfter];
                [self sendLoginHTMLFD:fd status:429 errorMessage:msg extraHeaders:extra];
            }
            return;
        }
        if ([path hasPrefix:@"/api/"]) {
            [self sendJSONFD:fd status:401 object:@{@"error": @"No autorizado"}];
        } else {
            [self sendRedirectFD:fd location:@"/login" extraHeaders:nil];
        }
        return;
    }

    // Authenticated routes
    if ([path isEqualToString:@"/"] && isGetOrHead) {
        NSString *p = [[NSBundle mainBundle] pathForResource:@"web_app" ofType:@"html"];
        NSData *html = p ? [NSData dataWithContentsOfFile:p] : [@"<h1>iPad Fotos</h1>" dataUsingEncoding:NSUTF8StringEncoding];
        [self sendResponseFD:fd
                      status:200
                  statusText:@"OK"
                 contentType:@"text/html; charset=utf-8"
                extraHeaders:@{
                    @"Cache-Control": @"no-cache",
                    @"X-Frame-Options": @"SAMEORIGIN"
                }
                        body:html
                    headOnly:isHead];
        return;
    }

    if ([path isEqualToString:@"/api/status"] && isGetOrHead) {
        PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
        NSDictionary *stor = [PhotoHTTPServer storageInfo];
        [self sendJSONFD:fd status:200 object:@{
            @"ok": @YES,
            @"device": [[UIDevice currentDevice] name] ?: @"iPad",
            @"ios": [[UIDevice currentDevice] systemVersion] ?: @"9.3.5",
            @"ip": [PhotoHTTPServer wifiIPAddress] ?: @"",
            @"port": @(self.port),
            @"photosAuthorized": @(st == PHAuthorizationStatusAuthorized),
            @"freeBytes": stor[@"freeBytes"] ?: @0,
            @"totalBytes": stor[@"totalBytes"] ?: @0
        }];
        return;
    }

    if ([path isEqualToString:@"/api/albums"] && isGetOrHead) {
        [self handleListAlbumsFD:fd];
        return;
    }

    if ([path isEqualToString:@"/api/photos"] && isGetOrHead) {
        [self handleListPhotosFD:fd query:query];
        return;
    }

    if ([path isEqualToString:@"/api/thumb"] && isGetOrHead) {
        [self handleThumbFD:fd assetId:query[@"id"] headOnly:isHead];
        return;
    }

    if ([path isEqualToString:@"/api/file"] && isGetOrHead) {
        BOOL dl = [query[@"download"] isEqualToString:@"1"];
        [self handlePhotoFileFD:fd assetId:query[@"id"] download:dl rangeHeader:headers[@"range"] headOnly:isHead];
        return;
    }

    if ([path isEqualToString:@"/api/photos/upload"] && [method isEqualToString:@"POST"]) {
        [self handlePhotoUploadFD:fd tempPath:tempUploadPath filename:SanitizeFilename(query[@"name"] ?: @"foto.jpg") clientIP:clientIP];
        return;
    }

    if ([path isEqualToString:@"/api/photos/delete"] && [method isEqualToString:@"POST"]) {
        [self handlePhotoDeleteFD:fd body:bodyData clientIP:clientIP];
        return;
    }

    if ([path isEqualToString:@"/api/photos/favorite"] && [method isEqualToString:@"POST"]) {
        [self handlePhotoFavoriteFD:fd body:bodyData];
        return;
    }

    if ([path isEqualToString:@"/api/docs"] && isGetOrHead) {
        [self handleListDocsFD:fd query:query];
        return;
    }

    if ([path isEqualToString:@"/api/docs/upload"] && [method isEqualToString:@"POST"]) {
        [self handleDocUploadFD:fd tempPath:tempUploadPath filename:SanitizeFilename(query[@"name"] ?: @"documento.pdf") clientIP:clientIP];
        return;
    }

    if ([path isEqualToString:@"/api/docs/file"] && isGetOrHead) {
        BOOL dl = [query[@"download"] isEqualToString:@"1"];
        [self handleDocFileFD:fd rawName:query[@"name"] download:dl rangeHeader:headers[@"range"] headOnly:isHead];
        return;
    }

    if ([path isEqualToString:@"/api/docs/rename"] && [method isEqualToString:@"POST"]) {
        [self handleDocRenameFD:fd body:bodyData];
        return;
    }

    if ([path isEqualToString:@"/api/docs/delete"] && [method isEqualToString:@"POST"]) {
        [self handleDocDeleteFD:fd body:bodyData clientIP:clientIP];
        return;
    }

    [self sendJSONFD:fd status:404 object:@{@"error": @"Ruta no encontrada"}];
}

- (void)sendLoginHTMLFD:(int)fd
                 status:(int)status
           errorMessage:(NSString *)errorMessage
           extraHeaders:(NSDictionary<NSString *, NSString *> *)extra {
    NSString *p = [[NSBundle mainBundle] pathForResource:@"web_login" ofType:@"html"];
    NSString *html = p ? [NSString stringWithContentsOfFile:p encoding:NSUTF8StringEncoding error:nil] : @"<h1>Login</h1>";
    BOOL showErr = (errorMessage.length > 0);
    html = [html stringByReplacingOccurrencesOfString:@"{{ERR_CLASS}}" withString:(showErr ? @"show" : @"")];
    html = [html stringByReplacingOccurrencesOfString:@"{{ERR_MSG}}" withString:(errorMessage ?: @"")];
    NSMutableDictionary *hdrs = [NSMutableDictionary dictionaryWithDictionary:extra ?: @{}];
    hdrs[@"Cache-Control"] = @"no-store";
    hdrs[@"X-Frame-Options"] = @"SAMEORIGIN";
    [self sendResponseFD:fd
                  status:status
              statusText:HTTPStatusText(status)
             contentType:@"text/html; charset=utf-8"
            extraHeaders:hdrs
                    body:[html dataUsingEncoding:NSUTF8StringEncoding]];
}

#pragma mark - Photos.framework ABM

- (NSString *)filenameForAsset:(PHAsset *)asset {
    NSArray<PHAssetResource *> *resources = [PHAssetResource assetResourcesForAsset:asset];
    if (resources.count > 0 && resources.firstObject.originalFilename.length > 0) {
        return resources.firstObject.originalFilename;
    }
    NSString *ext = (asset.mediaType == PHAssetMediaTypeVideo) ? @"MOV" : @"JPG";
    return [NSString stringWithFormat:@"IMG_%lu.%@", (unsigned long)([asset.localIdentifier hash] % 99999), ext];
}

- (void)handleListAlbumsFD:(int)fd {
    PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
    if (st != PHAuthorizationStatusAuthorized) {
        [self sendJSONFD:fd status:200 object:@{@"authStatus": @"denied", @"albums": @[]}];
        return;
    }

    NSMutableArray *albums = [NSMutableArray array];
    PHFetchResult<PHAsset *> *allAssets = [PHAsset fetchAssetsWithOptions:nil];
    [albums addObject:@{
        @"id": @"all",
        @"title": @"Todas las fotos y videos",
        @"kind": @"all",
        @"count": @(allAssets.count)
    }];

    void (^collectType)(PHAssetCollectionType, NSString *) = ^(PHAssetCollectionType ctype, NSString *kindLabel) {
        PHFetchResult<PHAssetCollection *> *res = [PHAssetCollection fetchAssetCollectionsWithType:ctype
                                                                                           subtype:PHAssetCollectionSubtypeAny
                                                                                           options:nil];
        [res enumerateObjectsUsingBlock:^(PHAssetCollection *coll, NSUInteger idx, BOOL *stop) {
            (void)idx;
            (void)stop;
            @autoreleasepool {
                PHFetchResult<PHAsset *> *assets = [PHAsset fetchAssetsInAssetCollection:coll options:nil];
                if (assets.count == 0) return;
                NSString *title = coll.localizedTitle.length > 0 ? coll.localizedTitle : @"Álbum";
                [albums addObject:@{
                    @"id": coll.localIdentifier ?: @"",
                    @"title": title,
                    @"kind": kindLabel,
                    @"count": @(assets.count)
                }];
            }
        }];
    };

    collectType(PHAssetCollectionTypeSmartAlbum, @"smart");
    collectType(PHAssetCollectionTypeAlbum, @"user");

    [self sendJSONFD:fd status:200 object:@{@"authStatus": @"authorized", @"albums": albums}];
}

- (void)handleListPhotosFD:(int)fd query:(NSDictionary<NSString *, NSString *> *)query {
    PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
    if (st != PHAuthorizationStatusAuthorized) {
        NSString *stStr = (st == PHAuthorizationStatusNotDetermined) ? @"notDetermined" : @"denied";
        [self sendJSONFD:fd status:200 object:@{
            @"authStatus": stStr,
            @"total": @0,
            @"page": @1,
            @"totalPages": @1,
            @"items": @[]
        }];
        return;
    }

    int64_t rawPage = query[@"page"] ? [query[@"page"] longLongValue] : 1;
    int64_t rawLimit = query[@"limit"] ? [query[@"limit"] longLongValue] : 24;
    int64_t page = MAX(1LL, rawPage);
    int64_t limit = MAX(6LL, MIN(60LL, rawLimit > 0 ? rawLimit : 24LL));
    NSString *type = query[@"type"] ?: @"all";
    NSString *albumId = query[@"album"] ?: @"all";
    NSString *searchQ = [[query[@"q"] ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];

    PHFetchOptions *opts = [[PHFetchOptions alloc] init];
    opts.sortDescriptors = @[[NSSortDescriptor sortDescriptorWithKey:@"creationDate" ascending:NO]];
    if ([type isEqualToString:@"image"]) {
        opts.predicate = [NSPredicate predicateWithFormat:@"mediaType == %d", PHAssetMediaTypeImage];
    } else if ([type isEqualToString:@"video"]) {
        opts.predicate = [NSPredicate predicateWithFormat:@"mediaType == %d", PHAssetMediaTypeVideo];
    } else if ([type isEqualToString:@"fav"]) {
        opts.predicate = [NSPredicate predicateWithFormat:@"favorite == YES"];
    }

    PHFetchResult<PHAsset *> *result = nil;
    if (albumId.length > 0 && ![albumId isEqualToString:@"all"]) {
        PHFetchResult<PHAssetCollection *> *colls = [PHAssetCollection fetchAssetCollectionsWithLocalIdentifiers:@[albumId] options:nil];
        if (colls.firstObject) {
            result = [PHAsset fetchAssetsInAssetCollection:colls.firstObject options:opts];
        }
    }
    if (!result) {
        result = [PHAsset fetchAssetsWithOptions:opts];
    }

    NSMutableArray *items = [NSMutableArray array];
    int64_t total = 0;
    int64_t totalPages = 1;

    if (searchQ.length > 0) {
        NSMutableArray<NSDictionary *> *matched = [NSMutableArray array];
        for (NSUInteger i = 0; i < result.count; i++) {
            @autoreleasepool {
                PHAsset *a = result[i];
                NSString *fname = [self filenameForAsset:a] ?: @"IMG.JPG";
                NSString *dateStr = ISOStringFromDate(a.creationDate);
                if ([[fname lowercaseString] containsString:searchQ] || [[dateStr lowercaseString] containsString:searchQ]) {
                    [matched addObject:@{
                        @"id": a.localIdentifier ?: @"",
                        @"filename": fname,
                        @"type": (a.mediaType == PHAssetMediaTypeVideo ? @"video" : @"image"),
                        @"width": @(a.pixelWidth),
                        @"height": @(a.pixelHeight),
                        @"duration": @(a.duration),
                        @"favorite": @(a.favorite),
                        @"date": dateStr
                    }];
                }
            }
        }
        total = (int64_t)matched.count;
        totalPages = MAX(1LL, (total + limit - 1LL) / limit);
        if (page > totalPages) page = totalPages;
        int64_t start = (page - 1LL) * limit;
        int64_t end = MIN(total, start + limit);
        for (int64_t i = start; i < end; i++) {
            [items addObject:matched[(NSUInteger)i]];
        }
    } else {
        total = (int64_t)result.count;
        totalPages = MAX(1LL, (total + limit - 1LL) / limit);
        if (page > totalPages) page = totalPages;
        int64_t start = (page - 1LL) * limit;
        int64_t end = MIN(total, start + limit);
        for (int64_t i = start; i < end; i++) {
            @autoreleasepool {
                PHAsset *a = result[(NSUInteger)i];
                NSString *fname = [self filenameForAsset:a];
                [items addObject:@{
                    @"id": a.localIdentifier ?: @"",
                    @"filename": fname ?: @"IMG.JPG",
                    @"type": (a.mediaType == PHAssetMediaTypeVideo ? @"video" : @"image"),
                    @"width": @(a.pixelWidth),
                    @"height": @(a.pixelHeight),
                    @"duration": @(a.duration),
                    @"favorite": @(a.favorite),
                    @"date": ISOStringFromDate(a.creationDate)
                }];
            }
        }
    }

    [self sendJSONFD:fd status:200 object:@{
        @"authStatus": @"authorized",
        @"total": @(total),
        @"page": @(page),
        @"limit": @(limit),
        @"totalPages": @(totalPages),
        @"items": items
    }];
}

- (void)handleThumbFD:(int)fd assetId:(NSString *)assetId headOnly:(BOOL)headOnly {
    if (assetId.length == 0) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"id requerido"}];
        return;
    }
    PHFetchResult<PHAsset *> *res = [PHAsset fetchAssetsWithLocalIdentifiers:@[assetId] options:nil];
    PHAsset *asset = res.firstObject;
    if (!asset) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Foto no encontrada"}];
        return;
    }

    PHImageRequestOptions *opts = [[PHImageRequestOptions alloc] init];
    opts.synchronous = YES;
    opts.deliveryMode = PHImageRequestOptionsDeliveryModeFastFormat;
    opts.resizeMode = PHImageRequestOptionsResizeModeFast;
    opts.networkAccessAllowed = YES;

    __block NSData *jpegData = nil;
    @autoreleasepool {
        [[PHImageManager defaultManager] requestImageForAsset:asset
                                                   targetSize:CGSizeMake(300, 300)
                                                  contentMode:PHImageContentModeAspectFill
                                                      options:opts
                                                resultHandler:^(UIImage *result, NSDictionary *info) {
            (void)info;
            if (result) {
                jpegData = UIImageJPEGRepresentation(result, 0.72);
            }
        }];
    }

    if (!jpegData) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"No se pudo generar miniatura"}];
        return;
    }

    [self sendResponseFD:fd
                  status:200
              statusText:@"OK"
             contentType:@"image/jpeg"
            extraHeaders:@{@"Cache-Control": @"private, max-age=3600"}
                    body:jpegData
                headOnly:headOnly];
}

- (void)handlePhotoFileFD:(int)fd
                  assetId:(NSString *)assetId
                 download:(BOOL)download
              rangeHeader:(NSString *)rangeHeader
                 headOnly:(BOOL)headOnly {
    if (assetId.length == 0) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"id requerido"}];
        return;
    }
    PHFetchResult<PHAsset *> *res = [PHAsset fetchAssetsWithLocalIdentifiers:@[assetId] options:nil];
    PHAsset *asset = res.firstObject;
    if (!asset) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Foto no encontrada"}];
        return;
    }

    NSString *fname = SanitizeFilename([self filenameForAsset:asset]);
    NSMutableDictionary *extra = [NSMutableDictionary dictionary];
    extra[@"Cache-Control"] = @"private, max-age=300";
    if (download) {
        extra[@"Content-Disposition"] = ContentDispositionAttachmentHeader(fname);
    }

    if (asset.mediaType == PHAssetMediaTypeVideo) {
        PHVideoRequestOptions *vopts = [[PHVideoRequestOptions alloc] init];
        vopts.networkAccessAllowed = YES;
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block NSString *videoPath = nil;
        [[PHImageManager defaultManager] requestAVAssetForVideo:asset options:vopts resultHandler:^(AVAsset *avAsset, AVAudioMix *audioMix, NSDictionary *info) {
            (void)audioMix;
            (void)info;
            if ([avAsset isKindOfClass:[AVURLAsset class]]) {
                videoPath = ((AVURLAsset *)avAsset).URL.path;
            }
            dispatch_semaphore_signal(sem);
        }];
        dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 30LL * (int64_t)NSEC_PER_SEC));

        NSString *tempExportPath = nil;
        if (videoPath.length == 0) {
            // Fallback for AVComposition / slow-mo videos using PHAssetResourceManager (iOS 9.0+)
            NSArray<PHAssetResource *> *resources = [PHAssetResource assetResourcesForAsset:asset];
            PHAssetResource *vidRes = nil;
            for (PHAssetResource *r in resources) {
                if (r.type == PHAssetResourceTypeVideo || r.type == PHAssetResourceTypeFullSizeVideo) {
                    vidRes = r;
                    break;
                }
            }
            if (vidRes) {
                NSString *ext = [fname pathExtension];
                NSString *tmpName = [NSString stringWithFormat:@"videoexp_%@.%@",
                                     [[NSUUID UUID] UUIDString],
                                     ext.length ? ext : @"mov"];
                tempExportPath = [NSTemporaryDirectory() stringByAppendingPathComponent:tmpName];
                PHAssetResourceRequestOptions *ropts = [[PHAssetResourceRequestOptions alloc] init];
                ropts.networkAccessAllowed = YES;
                dispatch_semaphore_t rsem = dispatch_semaphore_create(0);
                __block BOOL expOK = NO;
                [[PHAssetResourceManager defaultManager] writeDataForAssetResource:vidRes
                                                                            toFile:[NSURL fileURLWithPath:tempExportPath]
                                                                           options:ropts
                                                                 completionHandler:^(NSError *error) {
                    expOK = (error == nil);
                    dispatch_semaphore_signal(rsem);
                }];
                dispatch_semaphore_wait(rsem, dispatch_time(DISPATCH_TIME_NOW, 45LL * (int64_t)NSEC_PER_SEC));
                if (expOK) {
                    videoPath = tempExportPath;
                } else {
                    [[NSFileManager defaultManager] removeItemAtPath:tempExportPath error:nil];
                    tempExportPath = nil;
                }
            }
        }

        if (videoPath.length > 0) {
            [self streamFileFD:fd filePath:videoPath contentType:MimeForFilename(fname) rangeHeader:rangeHeader extraHeaders:extra headOnly:headOnly];
        } else {
            [self sendJSONFD:fd status:404 object:@{@"error": @"Video no disponible localmente"}];
        }
        if (tempExportPath.length > 0) {
            [[NSFileManager defaultManager] removeItemAtPath:tempExportPath error:nil];
        }
        return;
    }

    PHImageRequestOptions *opts = [[PHImageRequestOptions alloc] init];
    opts.synchronous = YES;
    opts.networkAccessAllowed = YES;
    opts.version = PHImageRequestOptionsVersionCurrent;

    __block NSData *imgData = nil;
    @autoreleasepool {
        [[PHImageManager defaultManager] requestImageDataForAsset:asset options:opts resultHandler:^(NSData *imageData, NSString *dataUTI, UIImageOrientation orientation, NSDictionary *info) {
            (void)dataUTI;
            (void)orientation;
            (void)info;
            imgData = imageData;
        }];
    }

    if (!imgData) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"No se pudo leer la imagen"}];
        return;
    }

    [self sendResponseFD:fd
                  status:200
              statusText:@"OK"
             contentType:MimeForFilename(fname)
            extraHeaders:extra
                    body:imgData
                headOnly:headOnly];
}

- (void)handlePhotoUploadFD:(int)fd tempPath:(NSString *)tempPath filename:(NSString *)filename clientIP:(NSString *)clientIP {
    if ([PHPhotoLibrary authorizationStatus] != PHAuthorizationStatusAuthorized) {
        [[NSFileManager defaultManager] removeItemAtPath:tempPath error:nil];
        [self sendJSONFD:fd status:403 object:@{@"error": @"Sin permiso de Fotos en el iPad"}];
        return;
    }

    NSURL *fileURL = [NSURL fileURLWithPath:tempPath];
    BOOL isVideo = IsVideoFilename(filename);

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    __block NSError *opErr = nil;
    __block NSString *createdId = nil;

    [[PHPhotoLibrary sharedPhotoLibrary] performChanges:^{
        PHAssetChangeRequest *req = nil;
        if (isVideo) {
            req = [PHAssetChangeRequest creationRequestForAssetFromVideoAtFileURL:fileURL];
        } else {
            req = [PHAssetChangeRequest creationRequestForAssetFromImageAtFileURL:fileURL];
            if (!req) {
                UIImage *img = [UIImage imageWithContentsOfFile:tempPath];
                if (img) req = [PHAssetChangeRequest creationRequestForAssetFromImage:img];
            }
        }
        createdId = req.placeholderForCreatedAsset.localIdentifier;
    } completionHandler:^(BOOL success, NSError *error) {
        ok = success;
        opErr = error;
        dispatch_semaphore_signal(sem);
    }];

    long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 60LL * (int64_t)NSEC_PER_SEC));
    [[NSFileManager defaultManager] removeItemAtPath:tempPath error:nil];

    if (timedOut != 0) {
        [self sendJSONFD:fd status:408 object:@{@"error": @"Tiempo agotado guardando en el Carrete"}];
        return;
    }

    if (ok) {
        [self emitLog:[NSString stringWithFormat:@"Alta en Carrete: %@ (desde %@)", filename, clientIP]];
        [self emitStatsChanged];
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"id": createdId ?: @"", @"filename": filename}];
    } else {
        NSString *msg = opErr.localizedDescription ?: @"No se pudo guardar en el Carrete (formato no soportado)";
        [self sendJSONFD:fd status:500 object:@{@"error": msg}];
    }
}

- (void)handlePhotoDeleteFD:(int)fd body:(NSData *)body clientIP:(NSString *)clientIP {
    id parsed = body ? [NSJSONSerialization JSONObjectWithData:body options:0 error:nil] : nil;
    NSDictionary *json = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
    NSArray *rawIds = [json[@"ids"] isKindOfClass:[NSArray class]] ? (NSArray *)json[@"ids"] : nil;
    NSMutableArray<NSString *> *ids = [NSMutableArray array];
    for (id item in rawIds) {
        if ([item isKindOfClass:[NSString class]] && ((NSString *)item).length > 0) {
            [ids addObject:(NSString *)item];
        }
    }
    if (ids.count == 0) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Lista de ids vacía o inválida"}];
        return;
    }

    PHFetchResult<PHAsset *> *assets = [PHAsset fetchAssetsWithLocalIdentifiers:ids options:nil];
    if (assets.count == 0) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"No se encontraron las fotos"}];
        return;
    }

    [self emitLog:[NSString stringWithFormat:@"Solicitud de borrado (%lu) desde %@ — confirmá en el iPad", (unsigned long)assets.count, clientIP]];

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    __block NSError *opErr = nil;

    [[PHPhotoLibrary sharedPhotoLibrary] performChanges:^{
        [PHAssetChangeRequest deleteAssets:assets];
    } completionHandler:^(BOOL success, NSError *error) {
        ok = success;
        opErr = error;
        dispatch_semaphore_signal(sem);
    }];

    long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 120LL * (int64_t)NSEC_PER_SEC));
    if (timedOut != 0) {
        [self sendJSONFD:fd status:408 object:@{@"error": @"Tiempo agotado esperando confirmación en el iPad"}];
        return;
    }

    if (ok) {
        [self emitLog:[NSString stringWithFormat:@"Baja confirmada: %lu elemento(s)", (unsigned long)assets.count]];
        [self emitStatsChanged];
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"deleted": @(assets.count)}];
    } else {
        NSString *msg = opErr.localizedDescription ?: @"Borrado cancelado en el iPad";
        [self sendJSONFD:fd status:400 object:@{@"error": msg}];
    }
}

- (void)handlePhotoFavoriteFD:(int)fd body:(NSData *)body {
    id parsed = body ? [NSJSONSerialization JSONObjectWithData:body options:0 error:nil] : nil;
    NSDictionary *json = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
    NSString *assetId = [json[@"id"] isKindOfClass:[NSString class]] ? (NSString *)json[@"id"] : nil;
    id favVal = json[@"favorite"];
    if (assetId.length == 0 || ![favVal respondsToSelector:@selector(boolValue)]) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Parámetros inválidos (id y favorite requeridos)"}];
        return;
    }
    BOOL fav = [favVal boolValue];

    PHFetchResult<PHAsset *> *assets = [PHAsset fetchAssetsWithLocalIdentifiers:@[assetId] options:nil];
    PHAsset *asset = assets.firstObject;
    if (!asset) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Foto no encontrada"}];
        return;
    }

    dispatch_semaphore_t sem = dispatch_semaphore_create(0);
    __block BOOL ok = NO;
    __block NSError *opErr = nil;
    [[PHPhotoLibrary sharedPhotoLibrary] performChanges:^{
        PHAssetChangeRequest *req = [PHAssetChangeRequest changeRequestForAsset:asset];
        req.favorite = fav;
    } completionHandler:^(BOOL success, NSError *error) {
        ok = success;
        opErr = error;
        dispatch_semaphore_signal(sem);
    }];
    long timedOut = dispatch_semaphore_wait(sem, dispatch_time(DISPATCH_TIME_NOW, 15LL * (int64_t)NSEC_PER_SEC));
    if (timedOut != 0) {
        [self sendJSONFD:fd status:408 object:@{@"error": @"Tiempo agotado actualizando favorita"}];
        return;
    }

    if (ok) {
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"favorite": @(fav)}];
    } else {
        [self sendJSONFD:fd status:500 object:@{@"error": opErr.localizedDescription ?: @"Error actualizando favorita"}];
    }
}

#pragma mark - Local PDFs / Documents ABM

- (void)handleListDocsFD:(int)fd query:(NSDictionary<NSString *, NSString *> *)query {
    NSString *dir = [PhotoHTTPServer documentsDirectory];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *names = [fm contentsOfDirectoryAtPath:dir error:nil] ?: @[];
    NSString *q = [[query[@"q"] ?: @"" stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]] lowercaseString];
    NSMutableArray *items = [NSMutableArray array];
    for (NSString *name in names) {
        if ([name hasPrefix:@"."]) continue;
        if (q.length > 0 && ![[name lowercaseString] containsString:q]) continue;
        NSString *full = [dir stringByAppendingPathComponent:name];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) continue;
        NSDictionary *attrs = [fm attributesOfItemAtPath:full error:nil];
        [items addObject:@{
            @"name": name,
            @"size": attrs[NSFileSize] ?: @0,
            @"mtime": ISOStringFromDate(attrs[NSFileModificationDate])
        }];
    }
    [items sortUsingComparator:^NSComparisonResult(NSDictionary *a, NSDictionary *b) {
        return [b[@"mtime"] compare:a[@"mtime"]];
    }];
    [self sendJSONFD:fd status:200 object:@{@"items": items}];
}

- (void)handleDocUploadFD:(int)fd tempPath:(NSString *)tempPath filename:(NSString *)filename clientIP:(NSString *)clientIP {
    NSString *safeName = SanitizeFilename(filename);
    NSString *dest = SafeDocDestPathForName(safeName);
    NSFileManager *fm = [NSFileManager defaultManager];
    if (!dest) {
        [fm removeItemAtPath:tempPath error:nil];
        [self sendJSONFD:fd status:400 object:@{@"error": @"Nombre de archivo inválido"}];
        return;
    }
    if ([fm fileExistsAtPath:dest]) [fm removeItemAtPath:dest error:nil];
    NSError *err = nil;
    BOOL ok = [fm moveItemAtPath:tempPath toPath:dest error:&err];
    if (ok) {
        [self emitLog:[NSString stringWithFormat:@"PDF/Doc subido: %@ (desde %@)", safeName, clientIP]];
        [self emitStatsChanged];
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"name": safeName}];
    } else {
        [fm removeItemAtPath:tempPath error:nil];
        [self sendJSONFD:fd status:500 object:@{@"error": err.localizedDescription ?: @"Error guardando archivo"}];
    }
}

- (void)handleDocFileFD:(int)fd
                rawName:(NSString *)rawName
               download:(BOOL)download
            rangeHeader:(NSString *)rangeHeader
               headOnly:(BOOL)headOnly {
    NSString *full = SafeDocPathForExistingName(rawName);
    if (!full) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Nombre de archivo inválido"}];
        return;
    }
    BOOL isDir = NO;
    if (![[NSFileManager defaultManager] fileExistsAtPath:full isDirectory:&isDir] || isDir) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Archivo no encontrado"}];
        return;
    }

    NSString *baseName = [full lastPathComponent];
    NSMutableDictionary *extra = [NSMutableDictionary dictionary];
    BOOL forceAttach = download || IsActiveContentFilename(baseName);
    if (forceAttach) {
        extra[@"Content-Disposition"] = ContentDispositionAttachmentHeader(baseName);
    }
    if (IsActiveContentFilename(baseName)) {
        extra[@"Content-Security-Policy"] = @"sandbox; default-src 'none'";
    }
    NSString *mime = IsActiveContentFilename(baseName) ? @"application/octet-stream" : MimeForFilename(baseName);
    [self streamFileFD:fd filePath:full contentType:mime rangeHeader:rangeHeader extraHeaders:extra headOnly:headOnly];
}

- (void)handleDocRenameFD:(int)fd body:(NSData *)body {
    id parsed = body ? [NSJSONSerialization JSONObjectWithData:body options:0 error:nil] : nil;
    NSDictionary *json = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
    NSString *src = SafeDocPathForExistingName(json[@"oldName"]);
    id rawNew = json[@"newName"];
    if (!src || ![rawNew isKindOfClass:[NSString class]] || [(NSString *)rawNew length] == 0) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Nombres inválidos"}];
        return;
    }
    NSString *newName = SanitizeFilename(rawNew);
    NSString *dst = SafeDocDestPathForName(newName);
    if (!dst) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Nombre destino inválido"}];
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:src isDirectory:&isDir] || isDir) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Archivo origen no encontrado"}];
        return;
    }
    if ([src isEqualToString:dst]) {
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"name": newName}];
        return;
    }
    if ([fm fileExistsAtPath:dst]) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Ya existe un archivo con ese nombre"}];
        return;
    }
    NSError *err = nil;
    if ([fm moveItemAtPath:src toPath:dst error:&err]) {
        [self emitStatsChanged];
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES, @"name": newName}];
    } else {
        [self sendJSONFD:fd status:400 object:@{@"error": err.localizedDescription ?: @"No se pudo renombrar"}];
    }
}

- (void)handleDocDeleteFD:(int)fd body:(NSData *)body clientIP:(NSString *)clientIP {
    id parsed = body ? [NSJSONSerialization JSONObjectWithData:body options:0 error:nil] : nil;
    NSDictionary *json = [parsed isKindOfClass:[NSDictionary class]] ? (NSDictionary *)parsed : nil;
    NSString *full = SafeDocPathForExistingName(json[@"name"]);
    if (!full) {
        [self sendJSONFD:fd status:400 object:@{@"error": @"Nombre de archivo inválido"}];
        return;
    }
    NSFileManager *fm = [NSFileManager defaultManager];
    BOOL isDir = NO;
    if (![fm fileExistsAtPath:full isDirectory:&isDir] || isDir) {
        [self sendJSONFD:fd status:404 object:@{@"error": @"Archivo no encontrado"}];
        return;
    }
    NSString *baseName = [full lastPathComponent];
    NSError *err = nil;
    if ([fm removeItemAtPath:full error:&err]) {
        [self emitLog:[NSString stringWithFormat:@"Doc borrado: %@ (desde %@)", baseName, clientIP]];
        [self emitStatsChanged];
        [self sendJSONFD:fd status:200 object:@{@"ok": @YES}];
    } else {
        [self sendJSONFD:fd status:400 object:@{@"error": err.localizedDescription ?: @"No se pudo borrar"}];
    }
}

@end
