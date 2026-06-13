# FPC 10a5:9200 single-sample RAW support / FPC 10a5:9200 单样本 RAW 支持

## English

This branch adds experimental support for the `10a5:9200` FPC Sensor
Controller to libfprint/fprintd on Fedora 44.

The current implementation is a practical bring-up version. It can enroll and
verify one finger by storing a single `112x88` grayscale image as a libfprint
RAW print template, then matching a later scan with normalized
cross-correlation and a small translation search.

### Status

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

### Security warning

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

### Supported device

Check your USB ID:

```sh
lsusb | grep -i '10a5:9200'
```

Expected device:

```text
10a5:9200 FPC Sensor Controller
```

### Build and install on Fedora 44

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

### Manual test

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

### Roll back

If this build was installed into `/usr/local`, remove the locally installed
libfprint files and restart fprintd:

```sh
sudo rm -f /usr/local/lib64/libfprint-2.so /usr/local/lib64/libfprint-2.so.2 /usr/local/lib64/libfprint-2.so.2.0.0
sudo ldconfig
sudo systemctl restart fprintd
```

Then confirm `ldd /usr/libexec/fprintd | grep libfprint` no longer points to
`/usr/local/lib64`.

### What not to publish

Do not publish local enrollment data, debug captures, Windows driver files, or
machine-specific sudoers snippets. In particular, keep these private:

- `/var/lib/fprint/`
- USB capture files such as `*.pcapng`
- Windows DLLs, probe binaries, and probe output logs
- local `debug.conf` files
- `/etc/sudoers.d/` snippets

The GitHub repository should contain only the libfprint source code changes and
documentation.

### Next milestone

The next planned release should move from one RAW sample to multiple templates
for the same finger. The verifier already understands the `F9RM` multi-template
container. The missing piece is a reliable way to acquire multiple same-finger
samples without making the device disappear during the same fprintd enrollment
session.

---

## 中文

这个分支为 Fedora 44 上的 libfprint/fprintd 增加了 `10a5:9200` FPC
Sensor Controller 的实验性支持。

当前实现是一个可用优先的 bring-up 版本：录入时保存一张 `112x88` 灰度图作为
libfprint RAW 指纹模板；验证时重新采集图像，再通过归一化互相关和小范围位移
搜索进行匹配。

### 当前状态

本地测试已可用：

- fprintd 能识别设备为 `FPC Sensor Controller`。
- 已处理 9200 专用 bulk IN endpoint `0x82`。
- 已实现 TLS 1.2 PSK 初始化和加密图像传输。
- 录入时保存 `FPI_PRINT_RAW` 模板。
- 验证时将当前扫描图与已保存 RAW 模板进行匹配。
- 已使用未来兼容的 `F9RM` RAW 容器格式；等稳定采集流程完成后，验证器已经能
  对多个子模板逐个匹配。

当前有意保留的限制：

- 录入只使用 1 张样本：`FPC_9200_ENROLL_SAMPLES = 1`。
- RAW 路径暂不支持 identify。
- 暂未启用同一次 fprintd enroll session 内多样本录入，因为测试中设备会在第
  一张样本后变为不可用。

### 安全警告

这不等价于成熟的厂商指纹模板算法。

已知限制：

- 录入数据基于 RAW 图像字节，不是设备固件生成的加固生物特征模板。
- 匹配算法是归一化互相关加位移搜索。它适合验证 Linux 原生可用性，但抗伪造、
  抗误识别能力弱于厂商匹配算法。
- 当前阈值只基于少量本地测试样本校准。
- 当前版本不建议用于 PAM 登录、屏幕解锁、sudo、磁盘解锁或任何高价值认证场景。

当前推荐用途：

- 只用 `fprintd-enroll` 和 `fprintd-verify` 手动测试录入和验证。
- 在启用任何认证集成前，先收集本人同指和错误手指的匹配分数。
- 将此分支视为实验性驱动 bring-up，而不是最终安全发布版。

### 支持设备

检查 USB ID：

```sh
lsusb | grep -i '10a5:9200'
```

预期设备：

```text
10a5:9200 FPC Sensor Controller
```

### Fedora 44 构建和安装

安装常见构建依赖：

```sh
sudo dnf install -y \
  git gcc gcc-c++ meson ninja-build pkgconf-pkg-config \
  glib2-devel libgusb-devel libusb1-devel nss-devel pixman-devel \
  gobject-introspection-devel gtk-doc openssl-devel systemd-devel \
  json-glib-devel cairo-devel gudev-devel
```

构建：

```sh
meson setup build --prefix=/usr/local
meson compile -C build
```

安装：

```sh
sudo meson install -C build
sudo ldconfig
sudo systemctl restart fprintd
```

确认 fprintd 使用 `/usr/local` 中的 libfprint：

```sh
ldd /usr/libexec/fprintd | grep libfprint
```

预期输出：

```text
libfprint-2.so.2 => /usr/local/lib64/libfprint-2.so.2
```

### 手动测试

如果需要，先删除旧指纹：

```sh
fprintd-delete "$USER"
```

录入一个手指：

```sh
fprintd-enroll "$USER"
```

验证：

```sh
fprintd-verify "$USER"
```

查看匹配分数日志：

```sh
sudo journalctl -u fprintd --since '10 minutes ago' --no-pager | \
  grep '10a5:9200 RAW match score'
```

示例日志：

```text
10a5:9200 RAW match score: 626 raw=836 (threshold 500, template 1/1, offset 6,24, radius 24, penalty 7)
```

第一个数字是用于判定是否匹配的 effective score。`raw` 是扣除 offset 惩罚前的
归一化互相关分数。

### 回滚

如果这个版本安装到了 `/usr/local`，可以删除本地安装的 libfprint 文件并重启
fprintd：

```sh
sudo rm -f /usr/local/lib64/libfprint-2.so /usr/local/lib64/libfprint-2.so.2 /usr/local/lib64/libfprint-2.so.2.0.0
sudo ldconfig
sudo systemctl restart fprintd
```

然后确认 `ldd /usr/libexec/fprintd | grep libfprint` 不再指向
`/usr/local/lib64`。

### 不应公开的内容

不要公开本地录入数据、调试抓包、Windows 驱动文件或本机 sudoers 配置。尤其要
保留以下内容为私有：

- `/var/lib/fprint/`
- USB 抓包文件，例如 `*.pcapng`
- Windows DLL、探针二进制文件和探针输出日志
- 本地 `debug.conf`
- `/etc/sudoers.d/` 片段

GitHub 仓库应只包含 libfprint 源码改动和公开文档。

### 下一阶段

下一版计划从单张 RAW 样本扩展到同一个手指的多个模板。验证器已经能理解 `F9RM`
多模板容器。当前缺少的是一种稳定的多次同指采集方式，不能让设备在同一次 fprintd
录入 session 中变为不可用。
