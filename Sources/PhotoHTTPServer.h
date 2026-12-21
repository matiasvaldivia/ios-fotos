#import <Foundation/Foundation.h>

@interface PhotoHTTPServer : NSObject

@property (atomic, assign, readonly) BOOL isRunning;
@property (atomic, assign) NSUInteger port;
@property (atomic, copy) NSString *username;
@property (atomic, copy) NSString *password;
@property (atomic, copy) void (^onLog)(NSString *message);
@property (atomic, copy) void (^onStatsChanged)(void);

+ (NSString *)wifiIPAddress;
+ (NSString *)documentsDirectory;
+ (NSDictionary<NSString *, NSNumber *> *)storageInfo;

- (BOOL)startWithError:(NSError **)error;
- (void)stop;
- (void)invalidateAllSessions;

@end
