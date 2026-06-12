# FPC 10a5:9200 single-sample RAW support

This branch adds experimental support for the `10a5:9200` FPC Sensor
Controller to libfprint/fprintd on Fedora 44.

The current implementation is a practical bring-up version. It can enroll and
verify one finger by storing a single `112x88` grayscale image as a libfprint
RAW print template, then matching a later scan with normalized
cross-correlation and a small translation search.

## Status

Working in local testing:

- fprintd detects the device as `FPC Sensor Controller`.
- The 9200-specific bulk IN endpoint `0x82` is handled.
- TLS 1.2 PSK initialization and encrypted image transfer are implemented.
- Enrollment stores a `FPI_PRINT_RAW` template.
- Verification compares the current scan against the stored RAW template.
- A future-compatible `F9RM` RAW container is used, so the verifier can already
  compare against multiple subtemplates once a reliable acquisition flow exists.

Current intentionally limited behavior:

- Enrollment uses one sample only: `FPC_9200_ENROLL_SAMPLES = 1`.
- Identify is not supported for this RAW path.
- Multi-sample enrollment in one fprintd enroll session is not enabled because
  the device became unavailable after the first sample during testing.

## Security warning

This is not equivalent to a mature vendor fingerprint template algorithm.

Known limitations:

- The enrolled data is based on RAW image bytes, not a hardened biometric
  template produced by the device firmware.
- Matching uses normalized cross-correlation with translation search. This is
  useful for proving native Linux functionality, but it has weaker spoofing and
  false-accept resistance than vendor matching.
- The threshold is calibrated from a small local test set only.
- This version is not recommended for PAM login, screen unlock, sudo, disk
  unlock, or any high-value authentication path.

Recommended use for now:

- Test enrollment and verification manually with `fprintd-enroll` and
  `fprintd-verify`.
- Collect same-finger and wrong-finger match scores before enabling any
  authentication integration.
- Treat this branch as an experimental driver bring-up, not a final security
  release.

## Supported device

Check your USB ID:

```sh
lsusb | grep -i '10a5:9200'
```

Expected device:

```text
10a5:9200 FPC Sensor Controller
```

## Build and install on Fedora 44

Install common build dependencies:

```sh
sudo dnf install -y \
  git gcc gcc-c++ meson ninja-build pkgconf-pkg-config \
  glib2-devel libgusb-devel libusb1-devel nss-devel pixman-devel \
  gobject-introspection-devel gtk-doc openssl-devel systemd-devel \
  json-glib-devel cairo-devel gudev-devel
```

Build:

```sh
meson setup build --prefix=/usr/local
meson compile -C build
```

Install:

```sh
sudo meson install -C build
sudo ldconfig
sudo systemctl restart fprintd
```

Confirm that fprintd resolves libfprint from `/usr/local`:

```sh
ldd /usr/libexec/fprintd | grep libfprint
```

Expected:

```text
libfprint-2.so.2 => /usr/local/lib64/libfprint-2.so.2
```

## Manual test

Delete old prints if needed:

```sh
fprintd-delete "$USER"
```

Enroll one finger:

```sh
fprintd-enroll "$USER"
```

Verify:

```sh
fprintd-verify "$USER"
```

Inspect score logs:

```sh
sudo journalctl -u fprintd --since '10 minutes ago' --no-pager | \
  grep '10a5:9200 RAW match score'
```

Example log:

```text
10a5:9200 RAW match score: 626 raw=836 (threshold 500, template 1/1, offset 6,24, radius 24, penalty 7)
```

The first number is the effective score used for the match decision. The raw
number is the normalized cross-correlation score before the offset penalty.

## Roll back

If this build was installed into `/usr/local`, remove the locally installed
libfprint files and restart fprintd:

```sh
sudo rm -f /usr/local/lib64/libfprint-2.so /usr/local/lib64/libfprint-2.so.2 /usr/local/lib64/libfprint-2.so.2.0.0
sudo ldconfig
sudo systemctl restart fprintd
```

Then confirm `ldd /usr/libexec/fprintd | grep libfprint` no longer points to
`/usr/local/lib64`.

## What not to publish

Do not publish local enrollment data, debug captures, Windows driver files, or
machine-specific sudoers snippets. In particular, keep these private:

- `/var/lib/fprint/`
- USB capture files such as `*.pcapng`
- Windows DLLs, probe binaries, and probe output logs
- local `debug.conf` files
- `/etc/sudoers.d/` snippets

The GitHub repository should contain only the libfprint source code changes and
documentation.

## Next milestone

The next planned release should move from one RAW sample to multiple templates
for the same finger. The verifier already understands the `F9RM` multi-template
container. The missing piece is a reliable way to acquire multiple same-finger
samples without making the device disappear during the same fprintd enrollment
session.
