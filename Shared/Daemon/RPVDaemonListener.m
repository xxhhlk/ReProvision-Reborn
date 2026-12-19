//
//  RPVDaemonListener.m
//  iOS Daemon
//
//  Created by Matt Clarke on 05/07/2018.
//  Copyright © 2018 Matt Clarke. All rights reserved.
//

#import "RPVDaemonListener.h"
#import <mach/mach_error.h>
#import <mach/mach_time.h>
#import <notify.h>
#import "Headers/IOKit/pwr_mgt/IOPMLibPrivate.h"
#import "RPVApplicationProtocol.h"
#import "../include/RPVNetworkPath.h"
#import "../include/RPVDaemonDebugLog.h"

#if TARGET_OS_TV
#define APPLICATION_IDENTIFIER "jp.soh.reprovision.tvos"
#else
#define APPLICATION_IDENTIFIER "jp.soh.reprovision.ios"
#endif

///////////////////////////////////////////////////////////////////////////
// Private API
///////////////////////////////////////////////////////////////////////////

#if __cplusplus
extern "C" {
#endif
// SpringBoardServices
BOOL SBSProcessIDForDisplayIdentifier(CFStringRef identifier, pid_t *pid);

// Needs the com.apple.backboardd.launchapplications entitlement
int SBSLaunchApplicationWithIdentifierAndLaunchOptions(CFStringRef identifier, CFDictionaryRef launchOptions, BOOL suspended);
CFStringRef SBSApplicationLaunchingErrorString(int error);

// BackBoardServices

#define BKSProcessAssertionFlagNone 0
#define BKSProcessAssertionFlagPreventSuspend (1 << 0)
#define BKSProcessAssertionFlagPreventThrottleDownCPU (1 << 1)
#define BKSProcessAssertionFlagAllowIdleSleep (1 << 2)
#define BKSProcessAssertionFlagWantsForegroundResourcePriority (1 << 3)

typedef enum {
    BKSProcessAssertionReasonNone,
    BKSProcessAssertionReasonAudio,
    BKSProcessAssertionReasonLocation,
    BKSProcessAssertionReasonExternalAccessory,
    BKSProcessAssertionReasonFinishTask,
    BKSProcessAssertionReasonBluetooth,
    BKSProcessAssertionReasonNetworkAuthentication,
    BKSProcessAssertionReasonBackgroundUI,
    BKSProcessAssertionReasonInterAppAudioStreaming,
    BKSProcessAssertionReasonViewServices
} BKSProcessAssertionReason;

#if __cplusplus
}
#endif

extern NSString *BKSActivateForEventOptionTypeBackgroundContentFetching;
extern NSString *BKSOpenApplicationOptionKeyActivateForEvent;

@interface BKSProcessAssertion : NSObject
- (id)initWithPID:(pid_t)arg1 flags:(unsigned int)arg2 reason:(BKSProcessAssertionReason)arg3 name:(NSString *)arg4 withHandler:(void (^)(BOOL success))arg5;
- (void)invalidate;
@end

typedef enum : NSUInteger {
    kNewSigningRoutine,
    kCheckForCredentials,
    kShowQueuedUpdate,
} RPVApplicationNotification;

///////////////////////////////////////////////////////////////////////////
// Main daemon class
///////////////////////////////////////////////////////////////////////////

@interface RPVDaemonListener ()

@property (nonatomic, strong) NSDictionary *settings;

@property (nonatomic, strong) NSTimer *assertionFallbackTimer;

@property (nonatomic, readwrite) BOOL updateQueuedForUnlock;
@property (nonatomic, readwrite) BOOL showQueuedAlertWhenDisplayOn;
@property (nonatomic, readwrite) BOOL displayState;
@property (nonatomic, readwrite) BOOL springboardDidLaunchSeen;

// Wall-clock dispatch timer: unlike NSTimer it keeps counting while the device sleeps.
@property (nonatomic, strong) dispatch_source_t signingTimer;

// Network awareness: when a signing pass is due without a network, wait for it
// instead of launching the app just to fail.
@property (nonatomic, strong) id networkMonitor;
@property (nonatomic, readwrite) BOOL networkReachable;
@property (nonatomic, readwrite) BOOL signingPendingForNetwork;
@property (nonatomic, strong) NSTimer *networkSettleTimer;
@property (nonatomic, readwrite) NSUInteger networkRetryAttempt;

// Baseline for the pending fire date, to report how long the device slept before it ran.
@property (nonatomic, strong) NSDate *armedFireDate;
@property (nonatomic, readwrite) uint64_t armedContinuousTime;
@property (nonatomic, readwrite) uint64_t armedAbsoluteTime;
@property (nonatomic, readwrite) NSUInteger screenOnCount;
@property (nonatomic, copy) NSString *loggedSchedule;

@property (nonatomic, strong) BKSProcessAssertion *applicationBackgroundAssertion;
@property (nonatomic, strong) NSXPCConnection *xpcConnection;
@property (nonatomic, strong) NSMutableArray *pendingXpcConnectionQueue;

@end

@implementation RPVDaemonListener

// The first check of a renewal cycle happens this long before an app reaches its re-sign threshold.
static const NSTimeInterval RPVSigningLeadTime = 12 * 60 * 60;
// Never sleep longer than this between checks, so stale expiry data corrects itself.
static const NSTimeInterval RPVMaximumSigningSleep = 48 * 60 * 60;
// How long the network must stay up before a deferred signing pass starts (ignores flapping Wi-Fi).
static const NSTimeInterval RPVNetworkSettleInterval = 10.0;

- (void)_performOnMainThread:(dispatch_block_t)block {
    if ([NSThread isMainThread]) {
        block();
    } else {
        dispatch_async(dispatch_get_main_queue(), block);
    }
}

- (void)reloadSettings {
    // Reload settings.
    NSLog(@"*** [reprovisiond] :: Reloading settings");

    CFPreferencesAppSynchronize(CFSTR(APPLICATION_IDENTIFIER));

    CFArrayRef keyList = CFPreferencesCopyKeyList(CFSTR(APPLICATION_IDENTIFIER), CFSTR("mobile"), kCFPreferencesAnyHost);

    if (!keyList) {
        self.settings = [NSMutableDictionary dictionary];
    } else {
        CFDictionaryRef dictionary = CFPreferencesCopyMultiple(keyList, CFSTR(APPLICATION_IDENTIFIER), CFSTR("mobile"), kCFPreferencesAnyHost);

        self.settings = [(__bridge NSDictionary *)dictionary copy];

        CFRelease(dictionary);
        CFRelease(keyList);
    }
}

- (void)setPreferenceKey:(NSString *)key withValue:(id)value {
    if (!key || !value) {
        NSLog(@"*** [reprovisiond] :: Not setting value, as one of the arguments is null");
        return;
    }

    NSMutableDictionary *mutableSettings = [self.settings mutableCopy];

    [mutableSettings setObject:value forKey:key];

    // Write to CFPreferences
    CFPreferencesSetValue((__bridge CFStringRef)key, (__bridge CFPropertyListRef)value, CFSTR(APPLICATION_IDENTIFIER), CFSTR("mobile"), kCFPreferencesCurrentHost);

    self.settings = mutableSettings;

    // Sync
    CFPreferencesAppSynchronize(CFSTR(APPLICATION_IDENTIFIER));
}

- (id)getPreferenceKey:(NSString *)key {
    return [self.settings objectForKey:key];
}

- (void)initialiseListener {
    // Setup notifications
    [self setupNotifyPosts];

    // Start timer for signing etc
    [self reloadSettings];

    // Setup states - assuming that we're starting with Cydia etc open
    // If from reboot, SpringBoard states will override this
    self.updateQueuedForUnlock = NO;
    self.displayState = YES;

    // Assume the network is up until the monitor reports otherwise.
    self.networkReachable = YES;
    [self _startNetworkMonitor];

    RPVDaemonDebugLog(@"daemon.start", @{
        @"heartbeat_hours": @([self heartbeatTimerInterval] / 3600.0),
        @"threshold_days": @([self _resignThresholdDays]),
        @"earliest_expiry": RPVDaemonDebugDate([self getPreferenceKey:@"earliestExpiryDate"]),
        @"stored_fire_date": RPVDaemonDebugDate([self getPreferenceKey:@"nextFireDate"])
    });

    // Load from disk the next fire date, and adjust signing timer for that
    [self _startSigningTimer];
}

- (int)_resignThresholdDays {
    id value = [self.settings objectForKey:@"thresholdForResigning"];
    return value ? [value intValue] : 2;
}

/// When no app is anywhere near its re-sign window, how long the daemon may
/// sleep before the first check of the next cycle. Returns 0 when there is
/// nothing to skip (unknown expiry, or already inside the window), in which
/// case the normal heartbeat applies.
- (NSTimeInterval)_farSleepInterval {
    NSDate *expiry = [self getPreferenceKey:@"earliestExpiryDate"];
    if (![expiry isKindOfClass:[NSDate class]])
        return 0;

    NSTimeInterval lead = [self _resignThresholdDays] * 24.0 * 60.0 * 60.0 + RPVSigningLeadTime;
    NSTimeInterval untilFirstCheck = [[expiry dateByAddingTimeInterval:-lead] timeIntervalSinceNow];

    if (untilFirstCheck <= [self heartbeatTimerInterval])
        return 0;

    return MIN(untilFirstCheck, RPVMaximumSigningSleep);
}

- (NSTimeInterval)_regularSigningInterval {
    NSTimeInterval sleep = [self _farSleepInterval];
    return sleep > 0 ? sleep : [self heartbeatTimerInterval];
}

- (void)_startNetworkMonitor {
    __weak RPVDaemonListener *weakSelf = self;
    dispatch_queue_t queue = dispatch_queue_create("jp.soh.reprovisiond.network", DISPATCH_QUEUE_SERIAL);
    self.networkMonitor = RPVNetworkPathMonitorStart(queue, ^(BOOL reachable) {
        [weakSelf _performOnMainThread:^{
            [weakSelf _networkReachabilityDidChange:reachable];
        }];
    });

    if (!self.networkMonitor)
        NSLog(@"*** [reprovisiond] :: Network monitor unavailable; assuming the network is always up.");
}

- (void)_networkReachabilityDidChange:(BOOL)reachable {
    if (reachable == self.networkReachable)
        return;

    self.networkReachable = reachable;
    RPVDaemonDebugLog(@"daemon.network", @{@"reachable": reachable ? @YES : @NO,
                                           @"signing_pending": self.signingPendingForNetwork ? @YES : @NO});

    [self.networkSettleTimer invalidate];
    self.networkSettleTimer = nil;

    if (!reachable || !self.signingPendingForNetwork)
        return;

    // Wait for the connection to stay up before signing, so a flapping link doesn't waste a pass.
    self.networkSettleTimer = [NSTimer timerWithTimeInterval:RPVNetworkSettleInterval target:self selector:@selector(_networkSettleTimerDidFire:) userInfo:nil repeats:NO];
    [[NSRunLoop mainRunLoop] addTimer:self.networkSettleTimer forMode:NSRunLoopCommonModes];
}

- (void)_networkSettleTimerDidFire:(NSTimer *)timer {
    self.networkSettleTimer = nil;

    if (!self.networkReachable || !self.signingPendingForNetwork)
        return;

    self.signingPendingForNetwork = NO;
    if (![self shouldAutomaticallyResign])
        return;

    RPVDaemonDebugLog(@"daemon.network.deferred_run", nil);
    [self _initiateNewSigningRoutine];
    [self _restartSigningTimerWithInterval:[self _regularSigningInterval]];
}

/// Delay before retrying when the network looks up but signing still failed (captive portal, Apple outage).
- (NSTimeInterval)_networkRetryDelayForAttempt:(NSUInteger)attempt {
    static const NSTimeInterval delays[] = {5 * 60, 15 * 60, 30 * 60, 60 * 60};
    NSTimeInterval delay = delays[MIN(attempt, (NSUInteger)3)];
    return MIN(delay, [self heartbeatTimerInterval]);
}

- (void)_startSigningTimer {
    NSDate *nextFireDate = [self getPreferenceKey:@"nextFireDate"];
    NSTimeInterval nextFireInterval = [self _regularSigningInterval];

    if (nextFireDate != nil) {
        nextFireInterval = [nextFireDate timeIntervalSinceDate:[NSDate date]];

        if (nextFireInterval < 0) {
            NSLog(@"*** [reprovisiond] :: DEBUG :: Fire date has been and gone whilst reprovisiond was not running!");
            nextFireInterval = 5;  // seconds
        }
    }

    [self _armSigningTimerWithInterval:nextFireInterval];
}

- (void)_cancelSigningTimer {
    if (self.signingTimer)
        dispatch_source_cancel(self.signingTimer);
    self.signingTimer = nil;
}

- (void)_armSigningTimerWithInterval:(NSTimeInterval)interval {
    interval = MAX(interval, 1.0);
    [self _cancelSigningTimer];

    NSDate *nextFireDate = [NSDate dateWithTimeIntervalSinceNow:interval];

    dispatch_source_t timer = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, dispatch_get_main_queue());
    dispatch_source_set_timer(timer, dispatch_walltime(NULL, (int64_t)(interval * NSEC_PER_SEC)), DISPATCH_TIME_FOREVER, NSEC_PER_SEC);
    __weak RPVDaemonListener *weakSelf = self;
    dispatch_source_set_event_handler(timer, ^{
        [weakSelf signingTimerDidFire:@"timer"];
    });
    self.signingTimer = timer;
    dispatch_resume(timer);

    // Re-arming the same date keeps the original baseline for the sleep report.
    if (!self.armedFireDate || fabs([nextFireDate timeIntervalSinceDate:self.armedFireDate]) > 2.0) {
        self.armedFireDate = nextFireDate;
        self.armedContinuousTime = mach_continuous_time();
        self.armedAbsoluteTime = mach_absolute_time();
        self.screenOnCount = 0;
    }

    // Persist next fire date in the event of crash or shutdown.
    [self setPreferenceKey:@"nextFireDate" withValue:nextFireDate];

    NSString *schedule = [NSString stringWithFormat:@"%@|%@|%d|%.0f", RPVDaemonDebugDate(nextFireDate),
                          RPVDaemonDebugDate([self getPreferenceKey:@"earliestExpiryDate"]),
                          [self _resignThresholdDays], [self heartbeatTimerInterval]];
    if (![schedule isEqualToString:self.loggedSchedule]) {
        self.loggedSchedule = schedule;
        RPVDaemonDebugLog(@"daemon.timer.scheduled", @{
            @"interval_minutes": @(round(interval / 60.0)),
            @"fire_at": RPVDaemonDebugDate(nextFireDate),
            @"earliest_expiry": RPVDaemonDebugDate([self getPreferenceKey:@"earliestExpiryDate"]),
            @"threshold_days": @([self _resignThresholdDays]),
            @"heartbeat_hours": @([self heartbeatTimerInterval] / 3600.0)
        });
    }
    [self _scheduleWakeForSigningDate:nextFireDate];
}

- (void)_scheduleWakeForSigningDate:(NSDate *)signingDate {
    [self _cancelAllWakeTimer];

    if (![self shouldAutomaticallyResign] || ![self trueBgResign] || !signingDate)
        return;

    // Wake just after the timer is due, so it fires as soon as the device is up.
    // Waking earlier risks the device going back to sleep before the timer expires.
    NSDate *wakeTime = [signingDate dateByAddingTimeInterval:1.0];
    NSDate *minimumWakeTime = [NSDate dateWithTimeIntervalSinceNow:1.0];
    if ([wakeTime compare:minimumWakeTime] == NSOrderedAscending)
        wakeTime = minimumWakeTime;

    IOReturn ret = IOPMSchedulePowerEvent((__bridge CFDateRef)wakeTime, CFSTR("jp.soh.reprovisiond"), CFSTR(kIOPMAutoWakeOrPowerOn));
    if (ret == kIOReturnSuccess)
        NSLog(@"*** [reprovisiond] :: Successfully set wake timer");
    else
        NSLog(@"*** [reprovisiond] :: Error occured when set wake timer");

    CFMutableDictionaryRef scheduleDict = CFDictionaryCreateMutable(NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    CFDictionaryAddValue(scheduleDict, CFSTR(kIOPMPowerEventTimeKey), (__bridge CFDateRef)[wakeTime dateByAddingTimeInterval:5]);
    CFDictionaryAddValue(scheduleDict, CFSTR(kIOPMPowerEventAppNameKey), CFSTR("jp.soh.reprovisiond"));
    // Behave like the system's own background wakes: not an alarm, and free to coalesce.
    CFDictionaryAddValue(scheduleDict, CFSTR(kIOPMPowerEventUserVisible), kCFBooleanFalse);
    int leewaySeconds = 300;
    CFNumberRef leeway = CFNumberCreate(NULL, kCFNumberIntType, &leewaySeconds);
    CFDictionaryAddValue(scheduleDict, CFSTR(kIOPMPowerEventLeewayKey), leeway);
    CFRelease(leeway);

    ret = IOPMRequestSysWake(scheduleDict);
    if (ret == kIOReturnSuccess)
        NSLog(@"*** [reprovisiond] :: Success IOPMRequestSysWake (at %@)", wakeTime);
    else
        NSLog(@"*** [reprovisiond] :: occured when set sys wake %s", mach_error_string(ret));
    CFRelease(scheduleDict);
}

- (void)_restartSigningTimerWithInterval:(NSTimeInterval)interval {
    NSLog(@"*** [reprovisiond] :: Restarting signing timer, next fire in: %f minutes", (float)interval / 60.0);
    [self _armSigningTimerWithInterval:interval];
}

- (void)_cancelAllWakeTimer {
    CFArrayRef events = IOPMCopyScheduledPowerEvents();
    if (events) {
        int i;
        CFIndex count = CFArrayGetCount(events);
        for (i = 0; i < count; i++) {
            CFDictionaryRef dict = (CFDictionaryRef)CFArrayGetValueAtIndex(events, i);
            CFStringRef id = (CFStringRef)CFDictionaryGetValue(dict, CFSTR(kIOPMPowerEventAppNameKey));
            if (CFEqual(id, CFSTR("jp.soh.reprovisiond"))) {
                CFDateRef EventTime = (CFDateRef)CFDictionaryGetValue(dict, CFSTR(kIOPMPowerEventTimeKey));
                CFStringRef EventType = (CFStringRef)CFDictionaryGetValue(dict, CFSTR(kIOPMPowerEventTypeKey));
                IOReturn ret = IOPMCancelScheduledPowerEvent(EventTime, id, EventType);
                if (ret == kIOReturnSuccess)
                    NSLog(@"Success cancel scheduled power event(s)");
                else
                    NSLog(@"Error: %s", mach_error_string(ret));
            }
        }
        CFRelease(events);
    }
}

- (NSTimeInterval)heartbeatTimerInterval {
    id value = [self.settings objectForKey:@"heartbeatTimerInterval"];
    int time = value ? [value intValue] : 2;

    NSTimeInterval interval = 3600;
    interval *= time;

    return interval;
}

- (BOOL)canSignInLowPowerMode {
    id value = [self.settings objectForKey:@"resignInLowPowerMode"];
    return value ? [value boolValue] : NO;
}

- (BOOL)trueBgResign {
    id value = [self.settings objectForKey:@"trueBgResign"];
    return value ? [value boolValue] : NO;
}

- (BOOL)shouldAutomaticallyResign {
    id value = [self.settings objectForKey:@"resign"];
    return value ? [value boolValue] : YES;
}

- (void)signingTimerDidFire:(id)sender {
    // Do checks for Low Power Mode stuff.
    BOOL isInLPM = [[NSProcessInfo processInfo] isLowPowerModeEnabled];

    NSString *action = @"sign";
    if (isInLPM && ![self canSignInLowPowerMode])
        action = @"skip_low_power";
    else if (![self shouldAutomaticallyResign])
        action = @"skip_disabled";
    else if (!self.networkReachable)
        action = @"wait_for_network";

    // mach_continuous_time counts while asleep and mach_absolute_time doesn't,
    // so the difference is how long the device was asleep before this fired.
    mach_timebase_info_data_t timebase;
    mach_timebase_info(&timebase);
    double secondsPerTick = (double)timebase.numer / timebase.denom / NSEC_PER_SEC;
    double waited = (mach_continuous_time() - self.armedContinuousTime) * secondsPerTick;
    double awake = (mach_absolute_time() - self.armedAbsoluteTime) * secondsPerTick;
    NSDate *dueDate = [self getPreferenceKey:@"nextFireDate"];
    RPVDaemonDebugLog(@"daemon.timer.fired", @{
        @"action": action,
        @"waited_seconds": @(round(waited)),
        @"slept_seconds": @(round(MAX(waited - awake, 0))),
        @"screen_on_count": @(self.screenOnCount),
        @"trigger": [sender isKindOfClass:[NSString class]] ? sender : @"unknown",
        @"late_seconds": @(dueDate ? round(-[dueDate timeIntervalSinceNow]) : 0),
        @"display_on": self.displayState ? @YES : @NO,
        @"low_power": isInLPM ? @YES : @NO
    });

    if (isInLPM && ![self canSignInLowPowerMode]) {
        NSLog(@"*** [reprovisiond] :: Signing skipped: in Low Power Mode, and user set to not sign.");
        [self _restartSigningTimerWithInterval:[self _regularSigningInterval]];
        return;
    }

    if (![self shouldAutomaticallyResign]) {
        NSLog(@"*** [reprovisiond] :: Signing skipped: user disabled automatic re-signing.");
        [self _cancelSigningTimer];
        [self _cancelAllWakeTimer];
        return;
    }

    if (!self.networkReachable) {
        // Don't launch the app just to fail: wait for the monitor to report the network back.
        NSLog(@"*** [reprovisiond] :: Signing due but there is no network; waiting for connectivity.");
        self.signingPendingForNetwork = YES;
        [self _restartSigningTimerWithInterval:[self _regularSigningInterval]];
        return;
    }

    NSLog(@"*** [reprovisiond] :: Signing timer fired: update now");
    self.signingPendingForNetwork = NO;
    [self _initiateNewSigningRoutine];

    // Restart the timer with the full duration.
    [self _restartSigningTimerWithInterval:[self _regularSigningInterval]];
}

- (void)_initiateNewSigningRoutine {
    // Launch our companion app backgrounded, and update the notification flag for it to
    // then initiate signing.
    NSLog(@"*** [reprovisiond] :: Starting new background signing routine.");
    [self _launchApplicationBackgroundedWithNotification:kNewSigningRoutine];
}

- (void)_initiateApplicationCheckForCredentials {
    // Launch our companion app backgrounded, and update the notification flag for it to
    // then initiate credential checks..
    NSLog(@"*** [reprovisiond] :: Requesting application to check login credentials.");
    [self _launchApplicationBackgroundedWithNotification:kCheckForCredentials];
}

- (void)_showApplicationNotificationForQueuedUpdate {
    NSLog(@"*** [reprovisiond] :: Requesting application to notify users of a queued update.");
    [self _launchApplicationBackgroundedWithNotification:kShowQueuedUpdate];
}

- (void)_launchApplicationBackgroundedWithNotification:(RPVApplicationNotification)notification {
    // Launch the application
    int result = [self _launchApplicationBackgroundedAndAquireAssertion];
    if (result) {
        // Error occured in launch.
#if TARGET_OS_SIMULATOR
#else
        NSLog(@"*** [reprovisiond] :: Error launching application: %@", SBSApplicationLaunchingErrorString(result));
#endif
    }

    // Queue notifications when not connected
    if (!self.xpcConnection) {
        [self remoteObjectProxyErrorHandler:notification];
        return;
    }

    // And call the remote XPC
    switch (notification) {
        case kNewSigningRoutine: {
            [[self.xpcConnection remoteObjectProxyWithErrorHandler:^(NSError *_Nonnull error) {
                [self remoteObjectProxyErrorHandler:notification];
            }] daemonDidRequestNewBackgroundSigning];
            break;
        }
        case kCheckForCredentials: {
            [[self.xpcConnection remoteObjectProxyWithErrorHandler:^(NSError *_Nonnull error) {
                [self remoteObjectProxyErrorHandler:notification];
            }] daemonDidRequestCredentialsCheck];
            break;
        }
        case kShowQueuedUpdate: {
            [[self.xpcConnection remoteObjectProxyWithErrorHandler:^(NSError *_Nonnull error) {
                [self remoteObjectProxyErrorHandler:notification];
            }] daemonDidRequestQueuedNotification];
            break;
        }
    }
}

- (void)remoteObjectProxyErrorHandler:(RPVApplicationNotification)notification {
    NSLog(@"*** reprovisiond :: Queuing notification %lu until connection is established", (unsigned long)notification);
    // Drop the message onto a queue, and go from there
    if (!self.pendingXpcConnectionQueue)
        self.pendingXpcConnectionQueue = [NSMutableArray array];

    [self.pendingXpcConnectionQueue addObject:[NSNumber numberWithInt:notification]];
}

- (int)_launchApplicationBackgroundedAndAquireAssertion {
#if TARGET_OS_SIMULATOR
    return 0;
#else

    pid_t servicePid = 0;
    SBSProcessIDForDisplayIdentifier(CFSTR(APPLICATION_IDENTIFIER), &servicePid);

    // If running, do assertion now.
    if (servicePid != 0) {
        [self _aquireApplicationBackgroundAssertion];
    }

    NSMutableDictionary *launchOptions = [@{} mutableCopy];
    NSDictionary *eventOptions = @{ BKSActivateForEventOptionTypeBackgroundContentFetching: @"" };

    [launchOptions setObject:eventOptions forKey:BKSOpenApplicationOptionKeyActivateForEvent];

    int result = SBSLaunchApplicationWithIdentifierAndLaunchOptions(CFSTR(APPLICATION_IDENTIFIER), (__bridge CFDictionaryRef)(launchOptions), 1);

    NSLog(@"*** [reprovisiond] :: Launched application with result: %d", result);
    if (result == 0 && servicePid == 0) {
        // Aquire assertion now that we're launched.
        [self _aquireApplicationBackgroundAssertion];
    }

    return result;
#endif
}

- (void)_aquireApplicationBackgroundAssertion {
#if TARGET_OS_SIMULATOR
    return;
#else
    pid_t servicePid;
    SBSProcessIDForDisplayIdentifier(CFSTR(APPLICATION_IDENTIFIER), &servicePid);

    if (servicePid != 0) {
        NSLog(@"*** [reprovisiond] :: Aquiring background assertion");

        __weak RPVDaemonListener *weakSelf = self;

        self.applicationBackgroundAssertion = [[BKSProcessAssertion alloc] initWithPID:servicePid flags:(BKSProcessAssertionFlagPreventSuspend | BKSProcessAssertionFlagAllowIdleSleep) reason:BKSProcessAssertionReasonFinishTask name:@APPLICATION_IDENTIFIER withHandler:^(BOOL success) {
            if (success) {
                // Need to do anything here?
                NSLog(@"*** [reprovisiond] :: Did aquire background assertion");

                // Start the fallback timer for removing the assertion.
                weakSelf.assertionFallbackTimer = [NSTimer scheduledTimerWithTimeInterval:60 target:weakSelf selector:@selector(_assertionFallbackDidFire:) userInfo:nil repeats:NO];
            } else {
                NSLog(@"*** [reprovisiond] :: Failed to aquire background assertion");
            }
        }];
    } else {
        // No PID!
        NSLog(@"*** [reprovisiond] :: Could not find application's PID, might be first launch.");
    }
#endif
}

- (void)_assertionFallbackDidFire:(id)sender {
    NSLog(@"*** [reprovisiond] :: Background assertion fallback did fire.");
    [self _releaseApplicationBackgroundAssertion];
}

- (void)_releaseApplicationBackgroundAssertion {
#if TARGET_OS_SIMULATOR
    return;
#else
    NSLog(@"*** [reprovisiond] :: Releasing background assertion");

    if (self.assertionFallbackTimer) {
        [self.assertionFallbackTimer invalidate];
        self.assertionFallbackTimer = nil;
    }

    [self.applicationBackgroundAssertion invalidate];
    self.applicationBackgroundAssertion = nil;
#endif
}

- (void)sb_didFinishLaunchingNotification {
    // Give the user a notification if they need to sign in to ReProvision after a respring/restart
    NSLog(@"*** [reprovisiond] :: SpringBoard did start launching.");

    // Setup state for new SpringBoard launch
    self.springboardDidLaunchSeen = YES;
    self.displayState = NO;
}

- (void)sb_didUIUnlockNotification {
    // Start a signing routine since we had one trigger whilst locked.
    NSLog(@"*** [reprovisiond] :: Device was unlocked.");

    //    self.uiLockState = NO;

    // Handle queued signing
    if (self.updateQueuedForUnlock) {
        self.updateQueuedForUnlock = NO;
        [self _initiateNewSigningRoutine];

        // Restart timer now with full duration!
        [self _restartSigningTimerWithInterval:[self _regularSigningInterval]];
    }

    // Handle launching the app for credentials checks after SpringBoard launches
    // e.g., this should be the first unlock
    if (self.springboardDidLaunchSeen) {
        self.springboardDidLaunchSeen = NO;

        NSLog(@"*** [reprovisiond] :: Checking credentials after reaching a sane point since SpringBoard launched.");
        [self _initiateApplicationCheckForCredentials];
    }
}

- (void)bb_backlightChanged:(int)state {
    if (state > 0 && !self.displayState)
        self.screenOnCount++;
    self.displayState = state > 0;

    if (state > 0) {
        NSLog(@"*** [reprovisiond] :: Display turned on");

        // Restarting timer as needed.
        {
            NSDate *nextFireDate = [self getPreferenceKey:@"nextFireDate"];
            NSTimeInterval nextFireInterval = [nextFireDate timeIntervalSinceDate:[NSDate date]];

            if (nextFireInterval <= 5) {  // seconds
                NSLog(@"*** [reprovisiond] :: DEBUG :: Timer would have (or is about to) expire, so requesting signing checks");
                NSLog(@"state: %i / nextFireDate: %@ / nextFireInterval: %f", state, nextFireDate, nextFireInterval);
                [self signingTimerDidFire:@"screen_on"];
            } else {
                // Restart the timer for this remaining interval
                NSLog(@"*** [reprovisiond] :: DEBUG :: Restarting signing timer due to wake, with interval: %f minutes", (float)nextFireInterval / 60.0);
                [self _restartSigningTimerWithInterval:nextFireInterval];
            }
        }
    } else {
        NSLog(@"*** [reprovisiond] :: Display turned off");

        // Stopping timer. If it fires when off, well, likely nothing happens due to be being in deep sleep
        NSLog(@"*** [reprovisiond] :: DEBUG :: Stopping signing timer due to sleep");
        [self _cancelSigningTimer];
    }
}

//////////////////////////////////////////////////////////////////////////
// XPC Handling
//////////////////////////////////////////////////////////////////////////

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    // Configure bi-directional communication
    NSLog(@"*** [reprovisiond] :: shouldAcceptNewConnection recieved.");

    [newConnection setExportedInterface:[NSXPCInterface interfaceWithProtocol:@protocol(RPVDaemonProtocol)]];
    [newConnection setExportedObject:self];

    self.xpcConnection = newConnection;

    // State management for the main application
    // When it is e.g. killed, then the invalidation handler is called
    __weak RPVDaemonListener *weakSelf = self;
    self.xpcConnection.interruptionHandler = ^{
        NSLog(@"*** reprovisiond :: Interruption handler called");
        [weakSelf.xpcConnection invalidate];
        weakSelf.xpcConnection = nil;
    };
    self.xpcConnection.invalidationHandler = ^{
        NSLog(@"*** reprovisiond :: Invalidation handler called");
        [weakSelf.xpcConnection invalidate];
        weakSelf.xpcConnection = nil;
    };

    newConnection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RPVApplicationProtocol)];
    [newConnection resume];

    return YES;
}

- (void)applicationDidLaunch {
    if (!self.pendingXpcConnectionQueue || self.pendingXpcConnectionQueue.count == 0) {
        NSLog(@"*** reprovisiond :: No pending notifications");
        [self _releaseApplicationBackgroundAssertion];

        return;
    }

    NSLog(@"*** reprovisiond :: Forwarding pending notifications");

    for (NSNumber *number in self.pendingXpcConnectionQueue) {
        RPVApplicationNotification notification = [number intValue];

        switch (notification) {
            case kNewSigningRoutine:
                [[self.xpcConnection remoteObjectProxy] daemonDidRequestNewBackgroundSigning];
                break;
            case kCheckForCredentials:
                [[self.xpcConnection remoteObjectProxy] daemonDidRequestCredentialsCheck];
                break;
            case kShowQueuedUpdate:
                [[self.xpcConnection remoteObjectProxy] daemonDidRequestQueuedNotification];
                break;
        }
    }

    [self.pendingXpcConnectionQueue removeAllObjects];
}

//////////////////////////////////////////////////////////////////////////
// Daemon protocol
//////////////////////////////////////////////////////////////////////////

- (void)applicationDidFinishTask {
    NSLog(@"*** [reprovisiond] :: applicationDidFinishTask recieved.");

    [self _releaseApplicationBackgroundAssertion];
}

- (void)applicationDidCompleteBackgroundSigningWithNetworkFailure:(BOOL)networkFailure {
    RPVDaemonDebugLog(@"daemon.signing.completed", @{@"network_failure": networkFailure ? @YES : @NO,
                                                     @"network_reachable": self.networkReachable ? @YES : @NO});

    if (!networkFailure) {
        self.networkRetryAttempt = 0;
        return;
    }

    if (!self.networkReachable) {
        // The monitor will start the deferred pass once the network is back.
        self.signingPendingForNetwork = YES;
        return;
    }

    // The network looks up but requests still fail, so no event will arrive. Back off and retry.
    NSTimeInterval delay = [self _networkRetryDelayForAttempt:self.networkRetryAttempt];
    self.networkRetryAttempt++;
    RPVDaemonDebugLog(@"daemon.network.retry", @{@"delay_minutes": @(delay / 60.0), @"attempt": @(self.networkRetryAttempt)});
    NSLog(@"*** [reprovisiond] :: Signing failed despite a network; retrying in %.0f minutes (attempt %lu).", delay / 60.0, (unsigned long)self.networkRetryAttempt);
    [self _restartSigningTimerWithInterval:delay];
}

- (void)applicationRequestsDebuggingBackgroundSigning {
    NSLog(@"*** [reprovisiond] :: applicationRequestsDebuggingBackgroundSigning recieved.");

    // Start a new background routine now.
    [self _initiateNewSigningRoutine];
}

- (void)applicationRequestsPreferencesUpdate {
    NSLog(@"*** [reprovisiond] :: applicationRequestsPreferencesUpdate recieved.");

    // Update our internal preferences from NSUserDefaults' shared suite.
    NSTimeInterval oldInterval = [self heartbeatTimerInterval];
    [self reloadSettings];
    NSTimeInterval newInterval = [self heartbeatTimerInterval];
    BOOL newAutomaticResign = [self shouldAutomaticallyResign];

    if (!newAutomaticResign) {
        [self _cancelSigningTimer];
        self.signingPendingForNetwork = NO;
        [self _cancelAllWakeTimer];
        return;
    }

    // Restart if prefs changed, or if the effective interval changed because
    // the app just published a new earliest expiry (far sleep applies now).
    NSTimeInterval effectiveInterval = [self _regularSigningInterval];
    RPVDaemonDebugLog(@"daemon.prefs.reloaded", @{
        @"heartbeat_hours": @(newInterval / 3600.0),
        @"effective_interval_minutes": @(round(effectiveInterval / 60.0)),
        @"earliest_expiry": RPVDaemonDebugDate([self getPreferenceKey:@"earliestExpiryDate"]),
        @"auto_resign": newAutomaticResign ? @YES : @NO
    });
    if (oldInterval != newInterval || effectiveInterval != newInterval)
        [self _restartSigningTimerWithInterval:effectiveInterval];
}

//////////////////////////////////////////////////////////////////////////
// notify.h stuff
//////////////////////////////////////////////////////////////////////////

- (void)setupNotifyPosts {
    int status;

    // Setup notifications for un/locking of the device.
    __weak RPVDaemonListener *weakSelf = self;
    status = notify_register_dispatch("com.apple.springboard.lockstate", &_lockstateToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_BACKGROUND, 0l), ^(int info) {
        uint64_t state = UINT64_MAX;
        notify_get_state(_lockstateToken, &state);

        if (state == 0) {
            [weakSelf sb_didUIUnlockNotification];
        }
        // else {
        //     [weakSelf sb_didUILockNotification];
        // }
    });

    // SpringBoard boot-up
    status = notify_register_dispatch("SBSpringBoardDidLaunchNotification", &_springboardBootToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_BACKGROUND, 0l), ^(int token) {
        // No state associated with this message.
        [weakSelf sb_didFinishLaunchingNotification];
    });

    // backboardd backlight changes
    status = notify_register_dispatch("com.apple.backboardd.backlight.changed", &_backboardBacklightChangedToken, dispatch_get_global_queue(DISPATCH_QUEUE_PRIORITY_HIGH, 0l), ^(int token) {
        uint64_t state = UINT64_MAX;
        notify_get_state(_backboardBacklightChangedToken, &state);

        [weakSelf bb_backlightChanged:(int)state];
    });
}
@end
