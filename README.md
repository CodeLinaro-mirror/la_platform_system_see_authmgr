# AuthMgr Rust Reference Implementation

This directory contains the vendor-agnostic code for the two participants in the AuthMgr protocol,
i.e. AuthMgr-FE (Front-End) and AuthMgr-BE (Back-End).

The AuthMgr protocol is defined in `hardware/interfaces/security/see/authmgr/aidl/`.

## Implementation

AuthMgr-FE Trusted Applet (TA) is usually included in the Android delivered pVMs with clients which need to access trusted services in the Trusted Execution Environment (TEE).

AuthMgr-BE TA should be implemented by the OEMs of the TEE on Android devices.
This implementation should:
1. Use the vendor-agnostic code in `authmgr-be/`.
2. Implement the vendor-specific traits defined in `authmgr-be/src/traits.rs`.

## Reference and Porting Guide

The implementation of the AuthMgr-BE TA for Trusty TEE is available at:
`trusty/user/app/authmgr/authmgr-be/`

For instructions on porting to other TEEs, see the porting guide at:
`trusty/user/app/authmgr/authmgr-be/PORTING_GUIDE.md`
