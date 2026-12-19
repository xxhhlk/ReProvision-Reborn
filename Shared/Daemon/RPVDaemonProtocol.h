//
//  RPVDaemonProtocol.h
//  ReProvision
//
//  Created by Matt Clarke on 24/08/2019.
//  Copyright © 2019 Matt Clarke. All rights reserved.
//

@protocol RPVDaemonProtocol <NSObject>

- (void)applicationDidLaunch;
- (void)applicationDidFinishTask;

- (void)applicationRequestsDebuggingBackgroundSigning;
- (void)applicationRequestsPreferencesUpdate;

// Tells the daemon whether the last background signing pass failed only
// because of the network, so it can wait for connectivity instead of sleeping
// a full interval.
- (void)applicationDidCompleteBackgroundSigningWithNetworkFailure:(BOOL)networkFailure;

@end
