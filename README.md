# Guardian.swift (iOS)

[![PR](https://img.shields.io/github/actions/workflow/status/auth0/Guardian.swift/pr.yml?branch=master&style=flat-square)](https://github.com/auth0/Guardian.swift/actions/workflows/pr.yml)
[![Coverage Status](https://img.shields.io/codecov/c/github/auth0/Guardian.swift/master.svg?style=flat-square)](https://codecov.io/github/auth0/Guardian.swift)
[![Version](https://img.shields.io/github/v/release/auth0/Guardian.swift?style=flat-square)](https://github.com/auth0/Guardian.swift/releases)
[![License](https://img.shields.io/github/license/auth0/Guardian.swift?style=flat-square)](LICENSE)
![Platform](https://img.shields.io/badge/platform-iOS%2015%2B-lightgrey.svg?style=flat-square)
[![Carthage compatible](https://img.shields.io/badge/Carthage-compatible-4BC51D.svg?style=flat-square)](https://github.com/Carthage/Carthage)
![Swift 5](https://img.shields.io/badge/Swift-5-orange.svg?style=flat-square)

[Guardian](https://auth0.com/docs/multifactor-authentication/guardian) is Auth0's multi-factor
authentication (MFA) service that provides a simple, safe way for you to implement MFA.

[Auth0](https://auth0.com) is an authentication broker that supports social identity providers as
well as enterprise identity providers such as Active Directory, LDAP, Google Apps and Salesforce.

This SDK allows you to integrate Auth0's Guardian multi-factor service in your own app, transforming
it in the second factor itself. Your users will get all the benefits of our frictionless
multi-factor authentication from your app.

## Requirements

iOS 15+ and Swift 5 is required in order to use Guardian. Apps that still support iOS 12 to 14 can stay on 1.10.0.

## Before getting started

To use this SDK you have to configure your tenant's Guardian service with your own push notification
credentials, otherwise you would not receive any push notifications. Please read the
[docs](https://auth0.com/docs/multifactor-authentication/guardian) about how to accomplish that.

## Install

#### Swift Package Manager

Add a package by selecting `File` → `Add Packages…` in Xcode’s menu bar.

Search for the Guardian SDK using the repo's URL:
```console
https://github.com/auth0/Guardian.swift
```
Next, set the **Dependency Rule** to be `Up to Next Major Version`.
Then, select **Add Package**.

#### Carthage

In your Cartfile add this line

```
github "auth0/Guardian.swift" ~> 1.11.0
```

#### CocoaPods

CocoaPods trunk has been read-only since 2026-12-02, so no new versions of the Guardian pod can be published. The pod is frozen at 1.11.0, the last version published there. Later versions are available through Swift Package Manager and Carthage only.

## Usage

`Guardian` is the core of the SDK. To get things going you'll have to import the library:

```swift
import Guardian
```

Set the domain for your auth0 tenant:
```swift
let tenantDomain      = "<tenant>.<region>.auth0.com"
```

alternatively you can use a custom domain if you configured one in your auth0 tenant:
```swift
let tenantDomain      = "<custom>"
```

### Enroll

An enrollment is a link between the second factor and an Auth0 account. When an account is enrolled
you'll need it to provide the second factor required to verify the identity.

For an enrollment you need the following things, besides your Guardian Domain:

- Enrollment Uri: The value encoded in the QR Code scanned from Guardian Web Widget or in your enrollment ticket sent to you, e.g. by email.
- APNS Token: Apple APNS token for the device and **MUST** be a `String`containing the 64 bytes (expressed in hexadecimal format)
- Signing & Verification Key: A RSA (Private/Public) key pair used to assert your identity with Auth0 Guardian

> In case your app is not yet using push notifications or you're not familiar with it, you should check their [docs](https://developer.apple.com/go/?id=push-notifications).

after your have all of them, you can enroll your device

```swift
Guardian
        .enroll(forDomain: tenantDomain,
                usingUri: "{ENROLLMENT_URI}",
                notificationToken: "{APNS_TOKEN}",
                signingKey: signingKey,
                verificationKey: verificationKey
                )
        .start { result in
            switch result {
            case .success(let enrolledDevice):
                // success, we have the enrollment device data available
            case .failure(let cause):
                // something failed, check cause to see what went wrong
            }
        }
```

On success you'll obtain the enrollment information, that should be secured stored in your application. This information includes the enrollment identifier, and the token for Guardian API associated to your device for updating or deleting your enrollment.

#### Signing & Verification Keys

Guardian.swift provides a convenience class to generate a signing key 

```swift
let signingKey = try DataRSAPrivateKey.new()
```

this key only exists in memory but you can obtain its `Data` representation and store securely e.g. in an encrypted SQLiteDB

```swift
// Store data
let data = signingKey.data
// performthe storage

// Load from Storage
let loadedKey = try DataRSAPrivateKey(data: data)
```

But if you just want to store inside iOS Keychain

```swift
let signingKey = try KeychainRSAPrivateKey.new(with: "com.myapp.mytag")
```

It will create it and store it automatically under the supplied tag, if you want to retrieve it using the tag

```swift
let signingKey = try KeychainRSAPrivateKey(tag: "com.myapp.mytag")
```

> The tags should be unique since it's the identifier of each key inside iOS Keychain.

and for the verification key, we can just obtain it from any `SigningKey` like this

```swift
let verificationKey = try signingKey.verificationKey()
```

### Allow a login request

Once you have the enrollment in place, you will receive a push notification every time the user has to validate his identity with MFA.

Guardian provides a method to parse the data received from APNs and return a `Notification` instance ready to be used.

```swift
if let notification = Guardian.notification(from: userInfo) {
    // we have received a Guardian push notification
}
```

Once you have the notification instance, you can easily allow the authentication request by using
the `allow` method. You'll also need some information from the enrolled device that you obtained previously.
In case you have more than one enrollment, you'll have to find the one that has the same `id` as the
notification (the `enrollmentId` property).

When you have the information, `device` parameter is anything that implements the protocol  `AuthenticatedDevice`

```swift
struct Authenticator: Guardian.AuthenticationDevice {
    let signingKey: SigningKey
    let localIdentifier: String
}
```
> Local identifier is the local id of the device, by default on enroll  `UIDevice.current.identifierForVendor`

Then just call

```swift
Guardian
        .authentication(forDomain: tenantDomain, device: device)
        .allow(notification: notification)
        .start { result in
            switch result {
            case .success:
                // the auth request was successfuly allowed
            case .failure(let cause):
                // something failed, check cause to see what went wrong
            }
        }
```

### Reject a login request

To deny an authentication request just call `reject` instead. You can also send a reject reason if
you want. The reject reason will be available in the guardian logs.

```swift
Guardian
        .authentication(forDomain: tenantDomain, device: device)
        .reject(notification: notification)
        // or reject(notification: notification, withReason: "hacked")
        .start { result in
            switch result {
            case .success:
                // the auth request was successfuly rejected
            case .failure(let cause):
                // something failed, check cause to see what went wrong
            }
        }
```

### Fetch rich consent details

When you receive a push notification, the presence of the property `tranactionLinkingId` indicates a
rich consent record may be associated to the transaction.

To fetch the rich consent details, you can use the `consent.fetch` method.

```swift
if let consentId = notification.transactionLinkingId {
    Guardian
        .consent(forDomain: tenantDomain)
        .fetch(consentId: consentId, notificationToken: notification.transactionToken, signingKey: enrollment.signingKey)
        .start { [unowned self] result in
            switch result {
            case .failure(let cause):
                // something failed, check cause to see what went wrong
            case .success(let payload):
                // present consent details to the user
            }
        }
}
```

#### Authorization Details

If Rich Authorization Rich Authorization Requests are being used, the consent record will contain the `authorization_details` values from the initial authentication request ([RFC 9396](https://datatracker.ietf.org/doc/html/rfc9396)) for rendering to the user for consent. You can access them in the `authorizationDetails` property of the requested details object which returns an array of objects containing each of the types. `authorization_details` values are essentially arbitary JSON objects but are guaranteed to have a `type` property which must be pre-registered with the Authorization Server. As such the can be queried in a dynamic manner like you might with JSON. 

```swift
let requestedDetails: ConsentRequestedDetails = payload.requestedDetails

let myAuthorizationDetailsTypes = requestedDetails.authorizationDetails[0].objectValue!;
let type = myAuthorizationDetailsTypes["type"]?.stringValue // Your pre-registered type value
let stringProperty = myAuthorizationDetailsTypes["string_property"]?.stringValue
let boolProperty = myAuthorizationDetailsTypes["bool_property"]?.boolValue
let numericProperty = myAuthorizationDetailsTypes["numeric_property"]?.doubleValue
let nestedObjectProperty = myAuthorizationDetailsTypes["nested_property"]?.objectValue
let nestedArrayProperty = myAuthorizationDetailsTypes["nested_array_property"]?.arrayValue

```

Typically the shape and type of `authorization_details` will be known at compile time. In such a case, `authorization_details` can be queried in a strongly-typed manner by first defining a struct that implements `AuthorizationDetailsType` to represent your object and making use of the `filterAuthorizationDetailsByType` helper function, which will return all authorization details that match this type. (Note: this function will ignore values that do not match this type, care should be taken to ensure all provided authorization details are presented to the end-user for consent)


```swift
struct Payment : AuthorizationDetailsType {
    static let type = "payment";
    let amount: Double;
    let currency: String;
}
...

let requestedDetails: ConsentRequestedDetails = payload.requestedDetails
let payments = requestedDetails.filterAuthorizationDetailsByType(Payment.self)
let firstPayment = payments.first!
let type: String = firstPayment.type // "payment"
let amount: Double = firstPayment.amount
let currency: String = firstPayment.currency 

```

### Construct a challenge response

A challenge response can be constructed directly for embedded flows that require it, using `constructChallengeResponse`. Supply the appropriate audience URL, the provided challenge and the decision to produce a response signed with the enrollment key. It throws a `GuardianError` with code `cannotSignTransactionChallenge` if signing fails, or `unavailableDeviceIdentifier` if the device has no local identifier.

```swift
let challengeResponse = try Guardian
        .constructChallengeResponse(url: URL(string: "https://example.com/verify")!,
                                    device: device,
                                    challenge: notification.challenge,
                                    accepted: true)
// send challengeResponse to the service that verifies it
```

### Unenroll

If you want to delete an enrollment -for example if you want to disable MFA- you can make the
following request:

```swift
Guardian
        .api(forDomain: tenantDomain)
        .device(forEnrollmentId: "{USER_ENROLLMENT_ID}", token: "{ENROLLMENT_DEVICE_TOKEN}")
        .delete()
        .start { result in
            switch result {
            case .success:
                // success, the enrollment was deleted
            case .failure(let cause):
                // something failed, check cause to see what went wrong
            }
        }
```

## Sample app

`GuardianApp/GuardianApp.xcodeproj` is a small app that enrolls a device, shows push login requests and lets you allow or deny them. It consumes this repository's `Package.swift` as a local Swift package, so it always builds against the SDK sources in your checkout and needs no Carthage bootstrap.

### Run it on the Simulator

1. Open `GuardianApp/GuardianApp.xcodeproj` and run the `GuardianApp` scheme on an iOS 15+ Simulator. No development team is needed: Simulator builds are signed to run locally.
2. Allow notifications when prompted. The app logs the tenant it uses (`Guardian tenant: ...`) and the push token (`DEVICE TOKEN = ...`) to the console.
3. Tap **Enroll**. The Simulator has no camera, so the app asks you to paste the enrollment link instead; paste the `otpauth://` link encoded in the enrollment QR code shown by the tenant.

On a physical device, set your own team (`DEVELOPMENT_TEAM`) in the target's Signing settings and change the bundle identifier if needed; the QR code is then scanned with the camera.

### Point it at a test tenant

The sample reads its tenant from `GuardianApp/GuardianApp/Guardian.plist`, which points at `https://guardian-demo.us.auth0.com`. To use another tenant, either:

- set `Domain` in `Guardian.plist` to your tenant, e.g. `https://your-tenant.us.auth0.com`
- or override it for one run with a launch argument, which takes precedence: add `-GuardianTenantDomain https://your-tenant.us.auth0.com` under the scheme's Run > Arguments, or launch with `xcrun simctl launch booted com.auth0.guardian.sample -GuardianTenantDomain https://your-tenant.us.auth0.com`

All Guardian SDK calls the sample makes live in `GuardianApp/GuardianApp/GuardianService.swift`, one function per section of this README.

For push login requests to reach the app, the tenant's Guardian push notifications must be configured with APNs credentials for the sample's bundle identifier (`com.auth0.guardian.sample`, development environment).

### UI test identifiers

The controls carry accessibility identifiers so UI-driven integration tests can locate them:

| Screen | Identifiers |
|---|---|
| Main | `enroll.button`, `unenroll.button`, `enrollment.identifier.label`, `enrollment.secret.label`, `enrollment.totp.label` |
| QR scanner | `qrScanner.camera`, `qrScanner.cancel.button`, and `enrollmentUri.textField` in the paste-link prompt |
| Login request | `notification.allow.button`, `notification.deny.button`, `notification.browser.label`, `notification.location.label`, `notification.date.label`, `notification.bindingMessage.label` |

The PR workflow builds the sample (`bundle exec fastlane ios build_sample`), so a change that breaks it fails CI.

## What is Auth0?

Auth0 helps you to:

* Add authentication with [multiple authentication sources](https://docs.auth0.com/identityproviders),
either social like **Google, Facebook, Microsoft Account, LinkedIn, GitHub, Twitter, Box, Salesforce,
amont others**, or enterprise identity systems like **Windows Azure AD, Google Apps, Active Directory,
ADFS or any SAML Identity Provider**.
* Add authentication through more traditional
**[username/password databases](https://docs.auth0.com/mysql-connection-tutorial)**.
* Add support for **[linking different user accounts](https://docs.auth0.com/link-accounts)** with
the same user.
* Support for generating signed [Json Web Tokens](https://docs.auth0.com/jwt) to call your APIs and
**flow the user identity** securely.
* Analytics of how, when and where users are logging in.
* Pull data from other sources and add it to the user profile, through
[JavaScript rules](https://docs.auth0.com/rules).

## Create a free account in Auth0

1. Go to [Auth0](https://auth0.com) and click Sign Up.
2. Use Google, GitHub or Microsoft Account to login.

## Issue Reporting

If you have found a bug or if you have a feature request, please report them at this repository
issues section. Please do not report security vulnerabilities on the public GitHub issue tracker.
The [Responsible Disclosure Program](https://auth0.com/whitehat) details the procedure for
disclosing security issues.

## Author

[Auth0](https://auth0.com)

## License

This project is licensed under the MIT license. See the [LICENSE](LICENSE) file for more info.
