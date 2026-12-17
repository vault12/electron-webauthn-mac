#ifndef WebAuthnMacBridge_h
#define WebAuthnMacBridge_h

#import <Foundation/Foundation.h>

/// The key of an error's name in its userInfo: canceled, matchedExcludedCredential, failed and so on.
extern NSString * _Nonnull const WebAuthnMacErrorNameKey;

@interface WebAuthnMacBridge: NSObject

+ (void)createCredential:(NSDictionary * _Nonnull)options completion:(void(^ _Nonnull)(NSDictionary* _Nullable result, NSError* _Nullable error))completion;
+ (void)getCredential:(NSDictionary * _Nonnull)options completion:(void(^ _Nonnull)(NSDictionary* _Nullable result, NSError* _Nullable error))completion;
+ (void)cancel;
+ (void)managePasswords;

@end

#endif
