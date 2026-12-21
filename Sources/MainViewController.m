#import "MainViewController.h"
#import "PhotoHTTPServer.h"
#import <Photos/Photos.h>
#import <QuickLook/QuickLook.h>
#import <SystemConfiguration/SystemConfiguration.h>
#import <netinet/in.h>

static NSString *FormatByteSize(unsigned long long bytes) {
    if (bytes < 1024ULL) {
        return [NSString stringWithFormat:@"%llu B", bytes];
    } else if (bytes < 1024ULL * 1024ULL) {
        return [NSString stringWithFormat:@"%.1f KB", bytes / 1024.0];
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        return [NSString stringWithFormat:@"%.2f MB", bytes / (1024.0 * 1024.0)];
    } else {
        return [NSString stringWithFormat:@"%.2f GB", bytes / (1024.0 * 1024.0 * 1024.0)];
    }
}

#pragma mark - Local Docs Viewer on iPad

@interface LocalDocsViewController : UITableViewController <QLPreviewControllerDataSource>
@property (nonatomic, strong) NSArray<NSString *> *files;
@property (nonatomic, copy) NSString *previewPath;
@end

@implementation LocalDocsViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.title = @"PDFs y Documentos en el iPad";
    self.navigationItem.rightBarButtonItem = [[UIBarButtonItem alloc] initWithTitle:@"Cerrar"
                                                                              style:UIBarButtonItemStyleDone
                                                                             target:self
                                                                             action:@selector(closeSelf)];
    [self reloadFiles];
}

- (void)closeSelf {
    [self dismissViewControllerAnimated:YES completion:nil];
}

- (void)reloadFiles {
    NSString *dir = [PhotoHTTPServer documentsDirectory];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray<NSString *> *raw = [fm contentsOfDirectoryAtPath:dir error:nil] ?: @[];
    NSMutableArray<NSString *> *list = [NSMutableArray array];
    for (NSString *n in raw) {
        if ([n hasPrefix:@"."]) continue;
        NSString *full = [dir stringByAppendingPathComponent:n];
        BOOL isDir = NO;
        if ([fm fileExistsAtPath:full isDirectory:&isDir] && !isDir) {
            [list addObject:n];
        }
    }
    [list sortUsingSelector:@selector(localizedCaseInsensitiveCompare:)];
    self.files = list;
    [self.tableView reloadData];
}

- (NSInteger)tableView:(UITableView *)tableView numberOfRowsInSection:(NSInteger)section {
    (void)tableView;
    (void)section;
    return MAX(1, (NSInteger)self.files.count);
}

- (UITableViewCell *)tableView:(UITableView *)tableView cellForRowAtIndexPath:(NSIndexPath *)indexPath {
    static NSString *cid = @"DocCell";
    UITableViewCell *cell = [tableView dequeueReusableCellWithIdentifier:cid];
    if (!cell) cell = [[UITableViewCell alloc] initWithStyle:UITableViewCellStyleSubtitle reuseIdentifier:cid];
    if (self.files.count == 0) {
        cell.textLabel.text = @"Todavía no subiste PDFs o archivos desde Windows.";
        cell.detailTextLabel.text = @"Usá la pestaña 'PDFs y Documentos' desde tu PC.";
        cell.accessoryType = UITableViewCellAccessoryNone;
        cell.selectionStyle = UITableViewCellSelectionStyleNone;
    } else {
        NSString *name = self.files[(NSUInteger)indexPath.row];
        NSString *full = [[PhotoHTTPServer documentsDirectory] stringByAppendingPathComponent:name];
        NSDictionary *a = [[NSFileManager defaultManager] attributesOfItemAtPath:full error:nil];
        unsigned long long sz = [a[NSFileSize] unsignedLongLongValue];
        cell.textLabel.text = name;
        cell.detailTextLabel.text = FormatByteSize(sz);
        cell.accessoryType = UITableViewCellAccessoryDisclosureIndicator;
        cell.selectionStyle = UITableViewCellSelectionStyleDefault;
    }
    return cell;
}

- (void)tableView:(UITableView *)tableView didSelectRowAtIndexPath:(NSIndexPath *)indexPath {
    [tableView deselectRowAtIndexPath:indexPath animated:YES];
    if (self.files.count == 0) return;
    NSString *name = self.files[(NSUInteger)indexPath.row];
    self.previewPath = [[PhotoHTTPServer documentsDirectory] stringByAppendingPathComponent:name];
    QLPreviewController *ql = [[QLPreviewController alloc] init];
    ql.dataSource = self;
    [self.navigationController pushViewController:ql animated:YES];
}

- (NSInteger)numberOfPreviewItemsInPreviewController:(QLPreviewController *)controller {
    (void)controller;
    return self.previewPath ? 1 : 0;
}

- (id<QLPreviewItem>)previewController:(QLPreviewController *)controller previewItemAtIndex:(NSInteger)index {
    (void)controller;
    (void)index;
    return [NSURL fileURLWithPath:self.previewPath];
}

@end

#pragma mark - Main iPad Dashboard

@interface MainViewController () <UITextFieldDelegate>
@property (nonatomic, strong) PhotoHTTPServer *server;
@property (nonatomic, strong) UIScrollView *scrollView;
@property (nonatomic, strong) UIView *contentView;

@property (nonatomic, strong) UILabel *statusBadge;
@property (nonatomic, strong) UISwitch *serverSwitch;
@property (nonatomic, strong) UILabel *urlLabel;
@property (nonatomic, strong) UILabel *statsLabel;
@property (nonatomic, strong) UIButton *permButton;

@property (nonatomic, strong) UITextField *userField;
@property (nonatomic, strong) UITextField *passField;
@property (nonatomic, strong) UITextField *portField;
@property (nonatomic, strong) UISwitch *awakeSwitch;

@property (nonatomic, strong) UITextView *logView;
@property (nonatomic, strong) NSMutableArray<NSString *> *logs;
@property (nonatomic, copy) NSString *lastKnownIP;
@property (nonatomic, strong) dispatch_source_t networkTimer;
@property (nonatomic, assign) SCNetworkReachabilityRef reachability;
@property (nonatomic, assign) BOOL wasBackgrounded;

- (void)checkNetworkChange;
@end

static void OnNetworkReachabilityChanged(SCNetworkReachabilityRef target, SCNetworkReachabilityFlags flags, void *info) {
    (void)target;
    (void)flags;
    if (!info) return;
    __weak MainViewController *weakVC = (__bridge MainViewController *)info;
    dispatch_async(dispatch_get_main_queue(), ^{
        [weakVC checkNetworkChange];
    });
}

static UIColor *RGB(int r, int g, int b) {
    return [UIColor colorWithRed:r/255.0 green:g/255.0 blue:b/255.0 alpha:1.0];
}

@implementation MainViewController

- (void)viewDidLoad {
    [super viewDidLoad];
    self.view.backgroundColor = RGB(11, 17, 32);
    self.logs = [NSMutableArray array];

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    NSString *savedUser = [ud stringForKey:@"srv_user"] ?: @"matias";
    NSString *savedPass = [ud stringForKey:@"srv_pass"] ?: @"ipad2026";
    NSInteger savedPort = [ud integerForKey:@"srv_port"];
    if (savedPort < 1024 || savedPort > 65535) savedPort = 8080;

    self.server = [[PhotoHTTPServer alloc] init];
    self.server.username = savedUser;
    self.server.password = savedPass;
    self.server.port = (NSUInteger)savedPort;

    __weak typeof(self) weakSelf = self;
    self.server.onLog = ^(NSString *msg) {
        [weakSelf appendLog:msg];
    };
    self.server.onStatsChanged = ^{
        [weakSelf refreshStats];
    };

    [self buildUIWithUser:savedUser pass:savedPass port:savedPort];
    [self requestPhotosPermissionIfNeeded];
    [self startServer];
    [self refreshStats];
    [self startNetworkMonitor];

    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onDidEnterBackground)
                                                 name:UIApplicationDidEnterBackgroundNotification
                                               object:nil];
    [[NSNotificationCenter defaultCenter] addObserver:self
                                             selector:@selector(onBecomeActive)
                                                 name:UIApplicationDidBecomeActiveNotification
                                               object:nil];
}

- (void)dealloc {
    [[NSNotificationCenter defaultCenter] removeObserver:self];
    if (self.networkTimer) {
        dispatch_source_cancel(self.networkTimer);
        self.networkTimer = nil;
    }
    if (self.reachability) {
        SCNetworkReachabilitySetCallback(self.reachability, NULL, NULL);
        SCNetworkReachabilityUnscheduleFromRunLoop(self.reachability, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
        CFRelease(self.reachability);
        self.reachability = NULL;
    }
    [self.server stop];
}

- (void)startNetworkMonitor {
    self.lastKnownIP = [PhotoHTTPServer wifiIPAddress] ?: @"";
    struct sockaddr_in zeroAddr;
    memset(&zeroAddr, 0, sizeof(zeroAddr));
    zeroAddr.sin_len = sizeof(zeroAddr);
    zeroAddr.sin_family = AF_INET;
    self.reachability = SCNetworkReachabilityCreateWithAddress(kCFAllocatorDefault, (const struct sockaddr *)&zeroAddr);
    if (self.reachability) {
        SCNetworkReachabilityContext ctx = {0, (__bridge void *)self, NULL, NULL, NULL};
        if (SCNetworkReachabilitySetCallback(self.reachability, OnNetworkReachabilityChanged, &ctx)) {
            SCNetworkReachabilityScheduleWithRunLoop(self.reachability, CFRunLoopGetMain(), kCFRunLoopDefaultMode);
        }
    }

    // Use GCD timer with weakSelf to avoid NSTimer retain cycle
    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer,
                              dispatch_time(DISPATCH_TIME_NOW, 4LL * (int64_t)NSEC_PER_SEC),
                              4ULL * NSEC_PER_SEC,
                              500ULL * NSEC_PER_MSEC);
    __weak typeof(self) weakSelf = self;
    dispatch_source_set_event_handler(timer, ^{
        [weakSelf checkNetworkChange];
    });
    self.networkTimer = timer;
    dispatch_resume(timer);
}

- (void)checkNetworkChange {
    NSString *curIP = [PhotoHTTPServer wifiIPAddress] ?: @"";
    if (![curIP isEqualToString:self.lastKnownIP ?: @""]) {
        self.lastKnownIP = curIP;
        if (curIP.length > 0) {
            [self appendLog:[NSString stringWithFormat:@"Cambio de red detectado — nueva IP: http://%@:%lu", curIP, (unsigned long)self.server.port]];
        } else {
            [self appendLog:@"Wi-Fi desconectado."];
        }
        [self refreshURLAndStatus];
    }
}

- (void)onDidEnterBackground {
    self.wasBackgrounded = YES;
}

- (void)onBecomeActive {
    BOOL returningFromBg = self.wasBackgrounded;
    self.wasBackgrounded = NO;
    [self refreshURLAndStatus];
    [self refreshStats];
    if (self.serverSwitch.isOn && (!self.server.isRunning || returningFromBg)) {
        // iOS 9 reclaims listening sockets when suspended in background; re-bind cleanly.
        [self startServer];
    }
    [self onToggleAwake];
}

- (UIStatusBarStyle)preferredStatusBarStyle {
    return UIStatusBarStyleLightContent;
}

- (BOOL)textFieldShouldReturn:(UITextField *)textField {
    [textField resignFirstResponder];
    return YES;
}

- (UIView *)makeCard {
    UIView *v = [[UIView alloc] initWithFrame:CGRectZero];
    v.backgroundColor = RGB(17, 24, 39);
    v.layer.cornerRadius = 14;
    v.layer.borderWidth = 1;
    v.layer.borderColor = RGB(31, 41, 55).CGColor;
    return v;
}

- (UITextField *)makeInput:(NSString *)placeholder value:(NSString *)val {
    UITextField *tf = [[UITextField alloc] initWithFrame:CGRectZero];
    tf.backgroundColor = RGB(15, 23, 42);
    tf.textColor = [UIColor whiteColor];
    tf.font = [UIFont systemFontOfSize:16];
    tf.text = val;
    tf.placeholder = placeholder;
    tf.autocorrectionType = UITextAutocorrectionTypeNo;
    tf.autocapitalizationType = UITextAutocapitalizationTypeNone;
    tf.returnKeyType = UIReturnKeyDone;
    tf.delegate = self;
    tf.layer.cornerRadius = 8;
    tf.layer.borderWidth = 1;
    tf.layer.borderColor = RGB(51, 65, 85).CGColor;
    UIView *pad = [[UIView alloc] initWithFrame:CGRectMake(0, 0, 10, 10)];
    tf.leftView = pad;
    tf.leftViewMode = UITextFieldViewModeAlways;
    return tf;
}

- (UIButton *)makeButton:(NSString *)title color:(UIColor *)color action:(SEL)sel {
    UIButton *b = [UIButton buttonWithType:UIButtonTypeSystem];
    [b setTitle:title forState:UIControlStateNormal];
    [b setTitleColor:[UIColor whiteColor] forState:UIControlStateNormal];
    b.titleLabel.font = [UIFont boldSystemFontOfSize:15];
    b.backgroundColor = color;
    b.layer.cornerRadius = 10;
    [b addTarget:self action:sel forControlEvents:UIControlEventTouchUpInside];
    return b;
}

- (void)buildUIWithUser:(NSString *)user pass:(NSString *)pass port:(NSInteger)port {
    self.scrollView = [[UIScrollView alloc] initWithFrame:self.view.bounds];
    self.scrollView.autoresizingMask = UIViewAutoresizingFlexibleWidth | UIViewAutoresizingFlexibleHeight;
    self.scrollView.keyboardDismissMode = UIScrollViewKeyboardDismissModeOnDrag;
    [self.view addSubview:self.scrollView];

    self.contentView = [[UIView alloc] initWithFrame:CGRectZero];
    [self.scrollView addSubview:self.contentView];

    // Header
    UILabel *titleLbl = [[UILabel alloc] initWithFrame:CGRectZero];
    titleLbl.tag = 101;
    titleLbl.text = @"iPad Fotos — Servidor Wi-Fi";
    titleLbl.textColor = [UIColor whiteColor];
    titleLbl.font = [UIFont boldSystemFontOfSize:26];
    [self.contentView addSubview:titleLbl];

    self.statusBadge = [[UILabel alloc] initWithFrame:CGRectZero];
    self.statusBadge.textAlignment = NSTextAlignmentCenter;
    self.statusBadge.font = [UIFont boldSystemFontOfSize:13];
    self.statusBadge.textColor = [UIColor whiteColor];
    self.statusBadge.layer.cornerRadius = 12;
    self.statusBadge.layer.masksToBounds = YES;
    [self.contentView addSubview:self.statusBadge];

    self.serverSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    self.serverSwitch.on = YES;
    self.serverSwitch.onTintColor = RGB(14, 165, 233);
    [self.serverSwitch addTarget:self action:@selector(onToggleServer) forControlEvents:UIControlEventValueChanged];
    [self.contentView addSubview:self.serverSwitch];

    // Card 1: IP & URL
    UIView *ipCard = [self makeCard];
    ipCard.tag = 201;
    [self.contentView addSubview:ipCard];

    UILabel *ipHint = [[UILabel alloc] initWithFrame:CGRectZero];
    ipHint.tag = 202;
    ipHint.text = @"Abrí esta dirección desde Windows (mismo Wi-Fi) para hacer ABM de tus fotos:";
    ipHint.textColor = RGB(148, 163, 184);
    ipHint.font = [UIFont systemFontOfSize:15];
    ipHint.numberOfLines = 0;
    [ipCard addSubview:ipHint];

    self.urlLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.urlLabel.textColor = RGB(56, 189, 248);
    self.urlLabel.font = [UIFont fontWithName:@"Menlo-Bold" size:28] ?: [UIFont boldSystemFontOfSize:26];
    self.urlLabel.adjustsFontSizeToFitWidth = YES;
    self.urlLabel.minimumScaleFactor = 0.6;
    [ipCard addSubview:self.urlLabel];

    UIButton *refreshIPBtn = [self makeButton:@"Actualizar IP" color:RGB(30, 41, 59) action:@selector(refreshURLAndStatus)];
    refreshIPBtn.tag = 203;
    [ipCard addSubview:refreshIPBtn];

    self.statsLabel = [[UILabel alloc] initWithFrame:CGRectZero];
    self.statsLabel.textColor = RGB(226, 232, 240);
    self.statsLabel.font = [UIFont systemFontOfSize:15];
    self.statsLabel.numberOfLines = 0;
    [ipCard addSubview:self.statsLabel];

    self.permButton = [self makeButton:@"Autorizar Carrete" color:RGB(217, 119, 6) action:@selector(onAskPhotoPermission)];
    [ipCard addSubview:self.permButton];

    UIButton *docsBtn = [self makeButton:@"Ver PDFs en el iPad" color:RGB(2, 132, 199) action:@selector(onOpenDocs)];
    docsBtn.tag = 204;
    [ipCard addSubview:docsBtn];

    // Card 2: Credentials
    UIView *cfgCard = [self makeCard];
    cfgCard.tag = 301;
    [self.contentView addSubview:cfgCard];

    UILabel *cfgTitle = [[UILabel alloc] initWithFrame:CGRectZero];
    cfgTitle.tag = 302;
    cfgTitle.text = @"Acceso y Seguridad (Usuario / Contraseña / Puerto)";
    cfgTitle.textColor = [UIColor whiteColor];
    cfgTitle.font = [UIFont boldSystemFontOfSize:17];
    [cfgCard addSubview:cfgTitle];

    UILabel *uLbl = [[UILabel alloc] initWithFrame:CGRectZero]; uLbl.tag = 303; uLbl.text = @"Usuario"; uLbl.textColor = RGB(148,163,184); uLbl.font = [UIFont systemFontOfSize:13]; [cfgCard addSubview:uLbl];
    UILabel *pLbl = [[UILabel alloc] initWithFrame:CGRectZero]; pLbl.tag = 304; pLbl.text = @"Contraseña"; pLbl.textColor = RGB(148,163,184); pLbl.font = [UIFont systemFontOfSize:13]; [cfgCard addSubview:pLbl];
    UILabel *ptLbl = [[UILabel alloc] initWithFrame:CGRectZero]; ptLbl.tag = 305; ptLbl.text = @"Puerto"; ptLbl.textColor = RGB(148,163,184); ptLbl.font = [UIFont systemFontOfSize:13]; [cfgCard addSubview:ptLbl];

    self.userField = [self makeInput:@"Usuario" value:user];
    self.passField = [self makeInput:@"Contraseña" value:pass];
    self.portField = [self makeInput:@"8080" value:[NSString stringWithFormat:@"%ld", (long)port]];
    self.portField.keyboardType = UIKeyboardTypeNumberPad;
    [cfgCard addSubview:self.userField];
    [cfgCard addSubview:self.passField];
    [cfgCard addSubview:self.portField];

    UILabel *awakeLbl = [[UILabel alloc] initWithFrame:CGRectZero];
    awakeLbl.tag = 306;
    awakeLbl.text = @"Mantener pantalla despierta mientras sirve";
    awakeLbl.textColor = RGB(203, 213, 225);
    awakeLbl.font = [UIFont systemFontOfSize:14];
    [cfgCard addSubview:awakeLbl];

    self.awakeSwitch = [[UISwitch alloc] initWithFrame:CGRectZero];
    self.awakeSwitch.on = YES;
    self.awakeSwitch.onTintColor = RGB(22, 163, 74);
    [self.awakeSwitch addTarget:self action:@selector(onToggleAwake) forControlEvents:UIControlEventValueChanged];
    [cfgCard addSubview:self.awakeSwitch];

    UIButton *saveBtn = [self makeButton:@"Guardar y reiniciar servidor" color:RGB(22, 163, 74) action:@selector(onSaveConfig)];
    saveBtn.tag = 307;
    [cfgCard addSubview:saveBtn];

    // Card 3: Activity Log
    UIView *logCard = [self makeCard];
    logCard.tag = 401;
    [self.contentView addSubview:logCard];

    UILabel *logTitle = [[UILabel alloc] initWithFrame:CGRectZero];
    logTitle.tag = 402;
    logTitle.text = @"Registro de actividad en vivo";
    logTitle.textColor = [UIColor whiteColor];
    logTitle.font = [UIFont boldSystemFontOfSize:16];
    [logCard addSubview:logTitle];

    self.logView = [[UITextView alloc] initWithFrame:CGRectZero];
    self.logView.backgroundColor = RGB(2, 6, 23);
    self.logView.textColor = RGB(134, 239, 172);
    self.logView.font = [UIFont fontWithName:@"Menlo" size:13] ?: [UIFont systemFontOfSize:13];
    self.logView.editable = NO;
    self.logView.layer.cornerRadius = 8;
    [logCard addSubview:self.logView];

    [UIApplication sharedApplication].idleTimerDisabled = YES;
}

- (void)viewDidLayoutSubviews {
    [super viewDidLayoutSubviews];
    CGFloat w = self.view.bounds.size.width;
    CGFloat pad = 22;
    CGFloat maxW = MIN(w - pad * 2, 860);
    CGFloat x0 = (w - maxW) / 2.0;
    CGFloat y = 34;

    UILabel *titleLbl = (UILabel *)[self.contentView viewWithTag:101];
    titleLbl.frame = CGRectMake(x0, y, maxW - 180, 36);
    self.statusBadge.frame = CGRectMake(x0 + maxW - 170, y + 4, 102, 26);
    self.serverSwitch.frame = CGRectMake(x0 + maxW - 56, y + 2, 51, 31);
    y += 50;

    // Card 1
    UIView *ipCard = [self.contentView viewWithTag:201];
    CGFloat cw = maxW - 36;
    [ipCard viewWithTag:202].frame = CGRectMake(18, 16, cw, 24);
    self.urlLabel.frame = CGRectMake(18, 44, cw - 132, 40);
    [ipCard viewWithTag:203].frame = CGRectMake(18 + cw - 122, 46, 122, 36);
    self.statsLabel.frame = CGRectMake(18, 92, cw, 64);
    CGFloat btnY = 164;
    if (self.permButton.hidden) {
        [ipCard viewWithTag:204].frame = CGRectMake(18, btnY, 210, 40);
    } else {
        self.permButton.frame = CGRectMake(18, btnY, 180, 40);
        [ipCard viewWithTag:204].frame = CGRectMake(210, btnY, 200, 40);
    }
    ipCard.frame = CGRectMake(x0, y, maxW, 220);
    y += 236;

    // Card 2
    UIView *cfgCard = [self.contentView viewWithTag:301];
    [cfgCard viewWithTag:302].frame = CGRectMake(18, 16, cw, 24);
    CGFloat colW = (cw - 24) / 3.0;
    [cfgCard viewWithTag:303].frame = CGRectMake(18, 48, colW, 18);
    [cfgCard viewWithTag:304].frame = CGRectMake(18 + colW + 12, 48, colW, 18);
    [cfgCard viewWithTag:305].frame = CGRectMake(18 + (colW + 12) * 2, 48, colW, 18);

    self.userField.frame = CGRectMake(18, 68, colW, 40);
    self.passField.frame = CGRectMake(18 + colW + 12, 68, colW, 40);
    self.portField.frame = CGRectMake(18 + (colW + 12) * 2, 68, colW, 40);

    [cfgCard viewWithTag:306].frame = CGRectMake(18, 124, cw - 290, 31);
    self.awakeSwitch.frame = CGRectMake(18 + cw - 280, 124, 51, 31);
    [cfgCard viewWithTag:307].frame = CGRectMake(18 + cw - 216, 120, 216, 40);
    cfgCard.frame = CGRectMake(x0, y, maxW, 178);
    y += 194;

    // Card 3
    UIView *logCard = [self.contentView viewWithTag:401];
    [logCard viewWithTag:402].frame = CGRectMake(18, 14, cw, 22);
    CGFloat logH = MAX(180, self.view.bounds.size.height - y - 70);
    self.logView.frame = CGRectMake(18, 42, cw, logH - 56);
    logCard.frame = CGRectMake(x0, y, maxW, logH);
    y += logH + 24;

    self.contentView.frame = CGRectMake(0, 0, w, y);
    self.scrollView.contentSize = CGSizeMake(w, y);
}

#pragma mark - Actions & State

- (void)appendLog:(NSString *)msg {
    static NSDateFormatter *tf = nil;
    static dispatch_once_t onceToken;
    dispatch_once(&onceToken, ^{
        tf = [[NSDateFormatter alloc] init];
        tf.dateFormat = @"HH:mm:ss";
    });
    NSString *line = [NSString stringWithFormat:@"[%@] %@", [tf stringFromDate:[NSDate date]], msg];
    [self.logs insertObject:line atIndex:0];
    if (self.logs.count > 60) [self.logs removeLastObject];
    self.logView.text = [self.logs componentsJoinedByString:@"\n"];
}

- (void)requestPhotosPermissionIfNeeded {
    PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
    if (st == PHAuthorizationStatusNotDetermined) {
        __weak typeof(self) weakSelf = self;
        [PHPhotoLibrary requestAuthorization:^(PHAuthorizationStatus status) {
            dispatch_async(dispatch_get_main_queue(), ^{
                __strong typeof(weakSelf) strongSelf = weakSelf;
                if (!strongSelf) return;
                [strongSelf appendLog:(status == PHAuthorizationStatusAuthorized ? @"Acceso al Carrete autorizado." : @"Acceso al Carrete denegado.")];
                [strongSelf refreshStats];
            });
        }];
    }
}

- (void)onAskPhotoPermission {
    PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
    if (st == PHAuthorizationStatusNotDetermined) {
        [self requestPhotosPermissionIfNeeded];
    } else if (st != PHAuthorizationStatusAuthorized) {
        NSURL *url = [NSURL URLWithString:UIApplicationOpenSettingsURLString];
        if (url) [[UIApplication sharedApplication] openURL:url];
    }
}

- (void)onOpenDocs {
    LocalDocsViewController *vc = [[LocalDocsViewController alloc] initWithStyle:UITableViewStylePlain];
    UINavigationController *nav = [[UINavigationController alloc] initWithRootViewController:vc];
    nav.modalPresentationStyle = UIModalPresentationFormSheet;
    [self presentViewController:nav animated:YES completion:nil];
}

- (void)startServer {
    NSError *err = nil;
    BOOL ok = [self.server startWithError:&err];
    if (!ok) {
        [self appendLog:[NSString stringWithFormat:@"Error: %@", err.localizedDescription]];
        self.serverSwitch.on = NO;
    }
    [self refreshURLAndStatus];
    [self onToggleAwake];
}

- (void)onToggleServer {
    if (self.serverSwitch.isOn) {
        [self startServer];
    } else {
        [self.server stop];
        [self appendLog:@"Servidor detenido."];
        [self refreshURLAndStatus];
        [self onToggleAwake];
    }
}

- (void)onToggleAwake {
    [UIApplication sharedApplication].idleTimerDisabled = (self.awakeSwitch.isOn && self.server.isRunning);
}

- (void)onSaveConfig {
    [self.view endEditing:YES];
    NSString *u = [self.userField.text stringByTrimmingCharactersInSet:[NSCharacterSet whitespaceAndNewlineCharacterSet]];
    NSString *p = self.passField.text ?: @"";
    NSInteger pt = [self.portField.text integerValue];
    if (u.length == 0) u = @"matias";
    if (p.length == 0) p = @"ipad2026";
    if (pt < 1024 || pt > 65535) pt = 8080;

    BOOL credsChanged = (![u isEqualToString:self.server.username ?: @""] ||
                         ![p isEqualToString:self.server.password ?: @""]);

    NSUserDefaults *ud = [NSUserDefaults standardUserDefaults];
    [ud setObject:u forKey:@"srv_user"];
    [ud setObject:p forKey:@"srv_pass"];
    [ud setInteger:pt forKey:@"srv_port"];
    [ud synchronize];

    self.server.username = u;
    self.server.password = p;
    self.server.port = (NSUInteger)pt;
    self.userField.text = u;
    self.passField.text = p;
    self.portField.text = [NSString stringWithFormat:@"%ld", (long)pt];

    if (credsChanged) {
        [self.server invalidateAllSessions];
        [self appendLog:@"Sesiones anteriores cerradas por cambio de credenciales."];
    }

    if (self.serverSwitch.isOn) {
        [self startServer];
    } else {
        [self refreshURLAndStatus];
        [self onToggleAwake];
    }
    [self appendLog:@"Configuración guardada."];
}

- (void)refreshURLAndStatus {
    NSString *ip = [PhotoHTTPServer wifiIPAddress];
    if (self.server.isRunning) {
        self.statusBadge.text = @"EN LÍNEA";
        self.statusBadge.backgroundColor = RGB(22, 163, 74);
        if (ip.length > 0) {
            self.urlLabel.text = [NSString stringWithFormat:@"http://%@:%lu", ip, (unsigned long)self.server.port];
        } else {
            self.urlLabel.text = @"Sin conexión Wi-Fi";
        }
    } else {
        self.statusBadge.text = @"APAGADO";
        self.statusBadge.backgroundColor = RGB(185, 28, 28);
        self.urlLabel.text = ip.length > 0 ? [NSString stringWithFormat:@"Detenido (IP %@)", ip] : @"Servidor detenido";
    }
}

- (void)refreshStats {
    PHAuthorizationStatus st = [PHPhotoLibrary authorizationStatus];
    NSString *photoTxt = @"Permiso de Carrete pendiente (tocá 'Autorizar Carrete')";
    if (st == PHAuthorizationStatusAuthorized) {
        PHFetchResult *all = [PHAsset fetchAssetsWithOptions:nil];
        photoTxt = [NSString stringWithFormat:@"Carrete del iPad: %lu fotos/videos listos para ABM", (unsigned long)all.count];
        self.permButton.hidden = YES;
    } else {
        self.permButton.hidden = NO;
    }

    NSString *docsDir = [PhotoHTTPServer documentsDirectory];
    NSFileManager *fm = [NSFileManager defaultManager];
    NSArray *docs = [fm contentsOfDirectoryAtPath:docsDir error:nil] ?: @[];
    NSInteger docCount = 0;
    for (NSString *n in docs) {
        if ([n hasPrefix:@"."]) continue;
        BOOL isDir = NO;
        if ([fm fileExistsAtPath:[docsDir stringByAppendingPathComponent:n] isDirectory:&isDir] && !isDir) {
            docCount++;
        }
    }

    NSDictionary *stor = [PhotoHTTPServer storageInfo];
    double freeGB = [stor[@"freeBytes"] unsignedLongLongValue] / (1024.0 * 1024.0 * 1024.0);
    double totalGB = [stor[@"totalBytes"] unsignedLongLongValue] / (1024.0 * 1024.0 * 1024.0);

    self.statsLabel.text = [NSString stringWithFormat:@"%@\nDocumentos / PDFs en el iPad: %ld\nAlmacenamiento libre: %.2f GB de %.2f GB",
                            photoTxt, (long)docCount, freeGB, totalGB];
    [self.view setNeedsLayout];
}

@end
