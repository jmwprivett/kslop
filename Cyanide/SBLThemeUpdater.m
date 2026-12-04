#import "SBLThemeUpdater.h"

#import "SBLArchiveExtractor.h"
#import "SettingsViewController.h"
#import "tweaks/snowboardlite.h"
#import <CommonCrypto/CommonDigest.h>
#import <stdio.h>

NSString * const SBLPulsarThemeSourceIdentifier = @"pulsar";

static NSString * const SBLPulsarContentsAPI =
    @"https://api.github.com/repos/jmwprivett/kslop/contents/pulsar.theme.zip?ref=main";
static NSString * const SBLPulsarPendingRevisionKey =
    @"SnowBoardRemix.Pulsar.PendingRevision.v1";
static NSString * const SBLThemeUpdateErrorDomain =
    @"SnowBoardLiteThemeUpdate";
static const NSUInteger SBLPulsarMaximumArchiveBytes = 64U * 1024U * 1024U;

static NSError *SBLThemeUpdateError(NSInteger code, NSString *message)
{
    return [NSError errorWithDomain:SBLThemeUpdateErrorDomain
                               code:code
                           userInfo:@{NSLocalizedDescriptionKey:
                               message ?: @"The Pulsar theme update failed."}];
}

static BOOL SBLIsLowercaseHexRevision(NSString *revision)
{
    if (![revision isKindOfClass:NSString.class] || revision.length != 40)
        return NO;
    NSCharacterSet *invalid = [[NSCharacterSet
        characterSetWithCharactersInString:@"0123456789abcdef"] invertedSet];
    return [revision rangeOfCharacterFromSet:invalid].location == NSNotFound;
}

static NSString *SBLGitBlobSHA1(NSData *data)
{
    if (![data isKindOfClass:NSData.class]) return nil;
    char header[64];
    int headerLength = snprintf(header, sizeof(header), "blob %lu",
                                (unsigned long)data.length);
    if (headerLength <= 0 || (NSUInteger)headerLength >= sizeof(header))
        return nil;
    const unsigned char terminator = 0;
    CC_SHA1_CTX context;
    CC_SHA1_Init(&context);
    CC_SHA1_Update(&context, header, (CC_LONG)headerLength);
    CC_SHA1_Update(&context, &terminator, 1);
    if (data.length > 0) {
        CC_SHA1_Update(&context, data.bytes, (CC_LONG)data.length);
    }
    unsigned char digest[CC_SHA1_DIGEST_LENGTH];
    CC_SHA1_Final(digest, &context);
    NSMutableString *hex = [NSMutableString
        stringWithCapacity:CC_SHA1_DIGEST_LENGTH * 2];
    for (NSUInteger i = 0; i < CC_SHA1_DIGEST_LENGTH; i++) {
        [hex appendFormat:@"%02x", digest[i]];
    }
    return hex;
}

static NSString *SBLRevisionPrefix(NSString *revision)
{
    return revision.length > 8 ? [revision substringToIndex:8] : revision;
}

BOOL SBLPulsarThemeUpdateIsPendingApply(void)
{
    NSDictionary *installed = settings_sbl_installed_remote_theme(
        SBLPulsarThemeSourceIdentifier);
    NSString *revision = [installed[@"sourceRevision"]
        isKindOfClass:NSString.class] ? installed[@"sourceRevision"] : nil;
    NSString *pending = [NSUserDefaults.standardUserDefaults
        stringForKey:SBLPulsarPendingRevisionKey];
    NSString *selected = [NSUserDefaults.standardUserDefaults
        stringForKey:kSettingsSnowBoardRemixSelectedThemeID];
    NSString *themeID = [installed[@"id"] isKindOfClass:NSString.class]
        ? installed[@"id"] : nil;
    return revision.length > 0 && [pending isEqualToString:revision] &&
        themeID.length > 0 && [selected isEqualToString:themeID];
}

NSString *SBLPulsarThemeUpdateStatusSummary(void)
{
    NSDictionary *installed = settings_sbl_installed_remote_theme(
        SBLPulsarThemeSourceIdentifier);
    NSString *revision = [installed[@"sourceRevision"]
        isKindOfClass:NSString.class] ? installed[@"sourceRevision"] : nil;
    if (revision.length == 0) {
        return @"Checks the kslop repo for /pulsar.theme.zip. The archive must contain an IconBundles directory.";
    }
    if (SBLPulsarThemeUpdateIsPendingApply()) {
        return [NSString stringWithFormat:
            @"Pulsar %@ is downloaded and selected. Apply it to reconcile changed, new, and removed icons.",
            SBLRevisionPrefix(revision)];
    }
    return [NSString stringWithFormat:
        @"Installed Pulsar revision %@. Check the kslop repo for a newer archive.",
        SBLRevisionPrefix(revision)];
}

void SBLMarkPulsarThemeUpdateApplied(void)
{
    if (!SBLPulsarThemeUpdateIsPendingApply()) return;
    [NSUserDefaults.standardUserDefaults
        removeObjectForKey:SBLPulsarPendingRevisionKey];
    [NSUserDefaults.standardUserDefaults synchronize];
}

void SBLCheckForPulsarThemeUpdate(SBLThemeUpdateCompletion completion)
{
    NSURL *url = [NSURL URLWithString:SBLPulsarContentsAPI];
    NSMutableURLRequest *request = [NSMutableURLRequest
        requestWithURL:url
           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
       timeoutInterval:15.0];
    [request setValue:@"application/vnd.github+json"
   forHTTPHeaderField:@"Accept"];
    [request setValue:@"kslop-pulsar-theme-updater"
   forHTTPHeaderField:@"User-Agent"];

    [[[NSURLSession sharedSession]
        dataTaskWithRequest:request
          completionHandler:^(NSData *data, NSURLResponse *response,
                              NSError *networkError) {
        if (networkError || data.length == 0) {
            if (completion) completion(nil, networkError ?:
                SBLThemeUpdateError(1, @"GitHub returned no theme metadata."));
            return;
        }
        NSHTTPURLResponse *http = [response
            isKindOfClass:NSHTTPURLResponse.class]
            ? (NSHTTPURLResponse *)response : nil;
        NSInteger status = http.statusCode;
        if (status != 200) {
            NSString *message = status == 404
                ? @"Pulsar is not in the repo yet. Add /pulsar.theme.zip on the main branch, then check again."
                : [NSString stringWithFormat:
                    @"GitHub returned HTTP %ld while checking Pulsar.",
                    (long)status];
            if (completion) completion(nil,
                SBLThemeUpdateError(status, message));
            return;
        }

        NSError *jsonError = nil;
        id object = [NSJSONSerialization JSONObjectWithData:data
                                                    options:0
                                                      error:&jsonError];
        NSDictionary *metadata = [object isKindOfClass:NSDictionary.class]
            ? object : nil;
        NSString *revision = [metadata[@"sha"] isKindOfClass:NSString.class]
            ? [metadata[@"sha"] lowercaseString] : nil;
        NSString *downloadString = [metadata[@"download_url"]
            isKindOfClass:NSString.class] ? metadata[@"download_url"] : nil;
        NSURL *downloadURL = downloadString.length > 0
            ? [NSURL URLWithString:downloadString] : nil;
        NSNumber *sizeNumber = [metadata[@"size"]
            isKindOfClass:NSNumber.class] ? metadata[@"size"] : nil;
        NSUInteger size = sizeNumber.unsignedIntegerValue;
        BOOL trustedDownloadURL =
            [downloadURL.scheme.lowercaseString isEqualToString:@"https"] &&
            [downloadURL.host.lowercaseString
                isEqualToString:@"raw.githubusercontent.com"] &&
            [downloadURL.path hasPrefix:@"/jmwprivett/kslop/"];
        if (jsonError || !metadata ||
            !SBLIsLowercaseHexRevision(revision) ||
            !trustedDownloadURL || size == 0 ||
            size > SBLPulsarMaximumArchiveBytes) {
            if (completion) completion(nil, SBLThemeUpdateError(
                2, @"GitHub's Pulsar entry was missing a trusted download URL, exact revision, or acceptable archive size."));
            return;
        }

        NSDictionary *installed = settings_sbl_installed_remote_theme(
            SBLPulsarThemeSourceIdentifier);
        NSString *installedRevision = [installed[@"sourceRevision"]
            isKindOfClass:NSString.class] ? installed[@"sourceRevision"] : @"";
        NSDictionary *result = @{
            @"ok": @YES,
            @"sourceIdentifier": SBLPulsarThemeSourceIdentifier,
            @"displayName": @"Pulsar",
            @"revision": revision,
            @"installedRevision": installedRevision,
            @"updateAvailable": @(![installedRevision isEqualToString:revision]),
            @"downloadURL": downloadURL.absoluteString,
            @"sourceURL": [metadata[@"html_url"]
                isKindOfClass:NSString.class] ? metadata[@"html_url"] : @"",
            @"archiveBytes": @(size),
        };
        if (completion) completion(result, nil);
    }] resume];
}

void SBLDownloadPulsarThemeUpdate(
    NSDictionary<NSString *, id> *checkResult,
    SBLThemeUpdateCompletion completion)
{
    NSString *revision = [checkResult[@"revision"]
        isKindOfClass:NSString.class] ? checkResult[@"revision"] : nil;
    NSString *downloadString = [checkResult[@"downloadURL"]
        isKindOfClass:NSString.class] ? checkResult[@"downloadURL"] : nil;
    NSURL *downloadURL = downloadString.length > 0
        ? [NSURL URLWithString:downloadString] : nil;
    NSNumber *sizeNumber = [checkResult[@"archiveBytes"]
        isKindOfClass:NSNumber.class] ? checkResult[@"archiveBytes"] : nil;
    NSUInteger expectedSize = sizeNumber.unsignedIntegerValue;
    BOOL trusted = SBLIsLowercaseHexRevision(revision) &&
        [downloadURL.scheme.lowercaseString isEqualToString:@"https"] &&
        [downloadURL.host.lowercaseString
            isEqualToString:@"raw.githubusercontent.com"] &&
        [downloadURL.path hasPrefix:@"/jmwprivett/kslop/"] &&
        expectedSize > 0 && expectedSize <= SBLPulsarMaximumArchiveBytes;
    if (!trusted) {
        if (completion) completion(nil, SBLThemeUpdateError(
            3, @"The checked Pulsar update metadata is no longer valid."));
        return;
    }

    NSMutableURLRequest *request = [NSMutableURLRequest
        requestWithURL:downloadURL
           cachePolicy:NSURLRequestReloadIgnoringLocalCacheData
       timeoutInterval:60.0];
    [request setValue:@"kslop-pulsar-theme-updater"
   forHTTPHeaderField:@"User-Agent"];
    [[[NSURLSession sharedSession]
        dataTaskWithRequest:request
          completionHandler:^(NSData *data, NSURLResponse *response,
                              NSError *networkError) {
        if (networkError || data.length == 0) {
            if (completion) completion(nil, networkError ?:
                SBLThemeUpdateError(4, @"GitHub returned no Pulsar archive."));
            return;
        }
        NSHTTPURLResponse *http = [response
            isKindOfClass:NSHTTPURLResponse.class]
            ? (NSHTTPURLResponse *)response : nil;
        NSInteger status = http.statusCode;
        if (status != 200 || data.length != expectedSize ||
            data.length > SBLPulsarMaximumArchiveBytes) {
            if (completion) completion(nil, SBLThemeUpdateError(
                5, @"The downloaded Pulsar archive did not match GitHub's declared size."));
            return;
        }
        NSString *actualRevision = SBLGitBlobSHA1(data);
        if (![actualRevision isEqualToString:revision]) {
            if (completion) completion(nil, SBLThemeUpdateError(
                6, @"The downloaded Pulsar archive failed exact Git blob verification."));
            return;
        }

        NSString *temporaryRoot = [NSTemporaryDirectory()
            stringByAppendingPathComponent:[NSString stringWithFormat:
                @"PulsarTheme-%@", NSUUID.UUID.UUIDString]];
        NSString *archivePath = [temporaryRoot
            stringByAppendingPathComponent:@"Pulsar.theme.zip"];
        NSString *extractedPath = [temporaryRoot
            stringByAppendingPathComponent:@"Extracted"];
        NSFileManager *fm = NSFileManager.defaultManager;
        NSError *operationError = nil;
        BOOL ok = [fm createDirectoryAtPath:temporaryRoot
                withIntermediateDirectories:YES attributes:nil
                                     error:&operationError] &&
            [data writeToFile:archivePath options:NSDataWritingAtomic
                        error:&operationError] &&
            SBLExtractArchiveToDirectory(
                [NSURL fileURLWithPath:archivePath], extractedPath,
                &operationError);
        if (ok) {
            ok = settings_sbl_import_remote_theme_named(
                [NSURL fileURLWithPath:extractedPath], @"Pulsar",
                SBLPulsarThemeSourceIdentifier, revision,
                [checkResult[@"sourceURL"] isKindOfClass:NSString.class]
                    ? checkResult[@"sourceURL"] : downloadURL.absoluteString,
                &operationError);
        }
        [fm removeItemAtPath:temporaryRoot error:nil];
        if (!ok) {
            if (completion) completion(nil, operationError ?:
                SBLThemeUpdateError(7,
                    @"The verified Pulsar archive could not be imported."));
            return;
        }

        [NSUserDefaults.standardUserDefaults setObject:revision
                                                forKey:SBLPulsarPendingRevisionKey];
        [NSUserDefaults.standardUserDefaults synchronize];
        NSDictionary *installed = settings_sbl_installed_remote_theme(
            SBLPulsarThemeSourceIdentifier) ?: @{};
        if (completion) completion(@{
            @"ok": @YES,
            @"stage": @"downloaded",
            @"revision": revision,
            @"theme": installed,
            @"pendingApply": @YES,
        }, nil);
    }] resume];
}
