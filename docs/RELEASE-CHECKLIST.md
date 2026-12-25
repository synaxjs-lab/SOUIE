# SOUIE 1.0 — publication gates

Authoring environment: verify the exact source ZIP and Debian package, full regression suite, real-loopback logic, aggregate export privacy, workspace reset and CLI self-test. Record results in TEST-RESULTS.txt. These are not an independent audit.

Before publishing the first GitHub Release:
- Owner confirms source/brand rights, license, repository visibility, privacy and private vulnerability reporting.
- GitHub workflows pass all test and build jobs. Verify native Windows executable self-test and temporary install/uninstall; perform actual native GUI testing on clean Windows 10/11 and target low-spec laptop. Test manual and native pickers, cancellation, export, backup and restore.
- Verify Linux package install/uninstall on supported distribution and actual GTK/browser GUI. Test accessibility, light/dark themes, keyboard and reduced motion in actual Chromium.
- Test accuracy and resource use on known synthetic and authorized projects, and obtain independent security review.
- Review dependency licenses and signing. Do not disable OS verification. Clearly disclose unsigned builds; checksums alone do not prove publisher identity.
- Android native app is not included; do not advertise an APK. Test the supplied HTML viewer on actual Android before advertising mobile support.
- Review draft assets, verify SHA256SUMS, then publish manually. Website, telemetry, payment and subscription functionality remain out of scope.

No release has been uploaded to GitHub by this project bundle.
